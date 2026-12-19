import type { SecurityEvent, UserRecord } from '../shared/types.ts';

export const FEATURE_NAMES = [
  'isAuthFailure',
  'isOffHours',
  'isUnknownDevice',
  'isNewCountry',
  'isUnknownIp',
  'privilegeDelta',
  'logBytesMb',
  'isSensitiveEventType',
  'userFailureBurst',
] as const;

export interface EventFeatureVector {
  eventId: string;
  values: number[];
  label?: 0 | 1;
}

/** Deterministic PRNG (Mulberry32) so ML splits and trees are reproducible */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function extractFeatures(
  events: SecurityEvent[],
  users: UserRecord[],
): EventFeatureVector[] {
  const userMap = new Map(users.map((u) => [u.username, u]));

  // Count failed auth bursts per user within +/- 30 min window
  const failuresByUser = new Map<string, number[]>();
  for (const ev of events) {
    if (ev.authResult === 'failure' || ev.eventType === 'login_failed' || ev.eventType === 'mfa_failed') {
      const ts = new Date(ev.timestamp).getTime();
      if (!Number.isNaN(ts)) {
        const list = failuresByUser.get(ev.userId) ?? [];
        list.push(ts);
        failuresByUser.set(ev.userId, list);
      }
    }
  }

  return events.map((ev) => {
    const profile = userMap.get(ev.userId);
    const dt = new Date(ev.timestamp);
    const hour = Number.isNaN(dt.getTime()) ? 12 : dt.getUTCHours();
    const isOffHours = profile
      ? hour < profile.normalHoursStart || hour > profile.normalHoursEnd
        ? 1
        : 0
      : hour < 7 || hour > 20
        ? 1
        : 0;

    const isAuthFailure =
      ev.authResult === 'failure' || ev.eventType === 'login_failed' || ev.eventType === 'mfa_failed'
        ? 1
        : 0;

    const isUnknownDevice = profile
      ? ev.deviceId === 'UNKNOWN' || !profile.knownDevices.includes(ev.deviceId)
        ? 1
        : 0
      : ev.deviceId.startsWith('DEV-UNK') || ev.deviceId === 'UNKNOWN'
        ? 1
        : 0;

    const isNewCountry = profile
      ? ev.country === 'UN' || !profile.knownCountries.includes(ev.country)
        ? 1
        : 0
      : ev.country !== 'IN'
        ? 1
        : 0;

    const isUnknownIp = profile
      ? !profile.knownIps.includes(ev.sourceIp)
        ? 1
        : 0
      : ev.sourceIp.startsWith('10.')
        ? 0
        : 1;

    const privilegeDelta = Math.min(3, Math.max(0, ev.privilegeDelta));
    const logBytesMb = Math.log10(1 + Math.max(0, ev.bytesTransferred) / 1_000_000);
    const isSensitiveEventType =
      ev.eventType === 'privilege_escalation' ||
      ev.eventType === 'role_change' ||
      ev.eventType === 'data_export' ||
      ev.eventType === 'policy_change'
        ? 1
        : 0;

    const ts = dt.getTime();
    const burstTimestamps = failuresByUser.get(ev.userId) ?? [];
    const burstCount = Number.isNaN(ts)
      ? 0
      : burstTimestamps.filter((x) => Math.abs(x - ts) <= 30 * 60_000).length;

    const label: 0 | 1 | undefined =
      ev.groundTruthLabel === 'malicious' ? 1 : ev.groundTruthLabel === 'benign' ? 0 : undefined;

    return {
      eventId: ev.id,
      values: [
        isAuthFailure,
        isOffHours,
        isUnknownDevice,
        isNewCountry,
        isUnknownIp,
        privilegeDelta,
        logBytesMb,
        isSensitiveEventType,
        Math.min(10, burstCount),
      ],
      label,
    };
  });
}

// ============================================================
// ISOLATION FOREST (Real Random Binary Isolation Trees)
// ============================================================

interface IsoNode {
  leafSize?: number;
  featureIdx?: number;
  splitValue?: number;
  left?: IsoNode;
  right?: IsoNode;
}

function harmonicApprox(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1)) / n;
}

function buildIsoTree(
  rows: number[][],
  depth: number,
  maxDepth: number,
  rng: () => number,
): IsoNode {
  if (depth >= maxDepth || rows.length <= 1) {
    return { leafSize: rows.length };
  }
  const numFeatures = rows[0].length;
  const featureIdx = Math.floor(rng() * numFeatures);
  let minVal = rows[0][featureIdx];
  let maxVal = rows[0][featureIdx];
  for (let i = 1; i < rows.length; i++) {
    const v = rows[i][featureIdx];
    if (v < minVal) minVal = v;
    if (v > maxVal) maxVal = v;
  }
  if (maxVal - minVal < 1e-9) {
    return { leafSize: rows.length };
  }
  const splitValue = minVal + rng() * (maxVal - minVal);
  const leftRows: number[][] = [];
  const rightRows: number[][] = [];
  for (const r of rows) {
    if (r[featureIdx] < splitValue) leftRows.push(r);
    else rightRows.push(r);
  }
  if (leftRows.length === 0 || rightRows.length === 0) {
    return { leafSize: rows.length };
  }
  return {
    featureIdx,
    splitValue,
    left: buildIsoTree(leftRows, depth + 1, maxDepth, rng),
    right: buildIsoTree(rightRows, depth + 1, maxDepth, rng),
  };
}

function pathLength(row: number[], node: IsoNode, currentDepth: number): number {
  if (node.leafSize !== undefined || node.featureIdx === undefined || node.splitValue === undefined) {
    return currentDepth + harmonicApprox(node.leafSize ?? 1);
  }
  if (row[node.featureIdx] < node.splitValue && node.left) {
    return pathLength(row, node.left, currentDepth + 1);
  }
  if (node.right) {
    return pathLength(row, node.right, currentDepth + 1);
  }
  return currentDepth;
}

export interface IsolationForestResult {
  scores: Map<string, number>;
  trees: number;
  sampleSize: number;
  threshold: number;
}

export function runIsolationForest(
  vectors: EventFeatureVector[],
  numTrees = 48,
  seed = 202612,
): IsolationForestResult {
  const scores = new Map<string, number>();
  if (vectors.length < 3) {
    for (const v of vectors) {
      const heuristic = Math.min(0.95, (v.values[0] + v.values[2] + v.values[5] + v.values[7]) / 4);
      scores.set(v.eventId, Number(heuristic.toFixed(3)));
    }
    return { scores, trees: 0, sampleSize: vectors.length, threshold: 0.56 };
  }

  const rng = mulberry32(seed);
  const sampleSize = Math.min(64, vectors.length);
  const maxDepth = Math.ceil(Math.log2(Math.max(2, sampleSize)));
  const forest: IsoNode[] = [];

  for (let t = 0; t < numTrees; t++) {
    const sample: number[][] = [];
    for (let s = 0; s < sampleSize; s++) {
      const idx = Math.floor(rng() * vectors.length);
      sample.push(vectors[idx].values);
    }
    forest.push(buildIsoTree(sample, 0, maxDepth, rng));
  }

  const cNorm = Math.max(1e-6, harmonicApprox(sampleSize));
  for (const v of vectors) {
    let totalPath = 0;
    for (const tree of forest) {
      totalPath += pathLength(v.values, tree, 0);
    }
    const avgPath = totalPath / forest.length;
    // Standard Isolation Forest anomaly score s(x, n) = 2^(-E(h(x))/c(n))
    const score = Math.pow(2, -avgPath / cNorm);
    scores.set(v.eventId, Number(Math.min(0.99, Math.max(0.01, score)).toFixed(3)));
  }

  return {
    scores,
    trees: numTrees,
    sampleSize,
    threshold: 0.56,
  };
}

// ============================================================
// RANDOM FOREST CLASSIFIER (Bootstrap-Aggregated Decision Trees)
// ============================================================

interface RFNode {
  prediction?: 0 | 1;
  featureIdx?: number;
  threshold?: number;
  left?: RFNode;
  right?: RFNode;
}

function giniImpurity(labels: Array<0 | 1>): number {
  if (labels.length === 0) return 0;
  let pos = 0;
  for (const l of labels) if (l === 1) pos++;
  const p = pos / labels.length;
  return 1 - p * p - (1 - p) * (1 - p);
}

function buildRFTree(
  samples: Array<{ values: number[]; label: 0 | 1 }>,
  depth: number,
  maxDepth: number,
  rng: () => number,
  featureCounts: number[],
): RFNode {
  const labels = samples.map((s) => s.label);
  const posCount = labels.filter((l) => l === 1).length;
  const majority: 0 | 1 = posCount >= labels.length - posCount ? 1 : 0;

  if (depth >= maxDepth || samples.length <= 2 || posCount === 0 || posCount === labels.length) {
    return { prediction: majority };
  }

  const numFeatures = samples[0].values.length;
  const mtry = Math.max(2, Math.floor(Math.sqrt(numFeatures)));
  const candidates: number[] = [];
  const pool = Array.from({ length: numFeatures }, (_, i) => i);
  for (let i = 0; i < mtry && pool.length > 0; i++) {
    const pick = Math.floor(rng() * pool.length);
    candidates.push(pool.splice(pick, 1)[0]);
  }

  const parentGini = giniImpurity(labels);
  let bestGain = 0;
  let bestFeature = -1;
  let bestThreshold = 0;
  let bestLeft: typeof samples = [];
  let bestRight: typeof samples = [];

  for (const fi of candidates) {
    const uniq = Array.from(new Set(samples.map((s) => s.values[fi]))).sort((a, b) => a - b);
    for (let i = 0; i < uniq.length - 1; i++) {
      const thresh = (uniq[i] + uniq[i + 1]) / 2;
      const left = samples.filter((s) => s.values[fi] <= thresh);
      const right = samples.filter((s) => s.values[fi] > thresh);
      if (left.length === 0 || right.length === 0) continue;
      const weightedGini =
        (left.length / samples.length) * giniImpurity(left.map((x) => x.label)) +
        (right.length / samples.length) * giniImpurity(right.map((x) => x.label));
      const gain = parentGini - weightedGini;
      if (gain > bestGain) {
        bestGain = gain;
        bestFeature = fi;
        bestThreshold = thresh;
        bestLeft = left;
        bestRight = right;
      }
    }
  }

  if (bestFeature === -1 || bestGain <= 1e-6) {
    return { prediction: majority };
  }

  featureCounts[bestFeature] += bestGain * samples.length;

  return {
    featureIdx: bestFeature,
    threshold: bestThreshold,
    left: buildRFTree(bestLeft, depth + 1, maxDepth, rng, featureCounts),
    right: buildRFTree(bestRight, depth + 1, maxDepth, rng, featureCounts),
  };
}

function predictRFTree(values: number[], node: RFNode): 0 | 1 {
  if (node.prediction !== undefined || node.featureIdx === undefined || node.threshold === undefined) {
    return node.prediction ?? 0;
  }
  if (values[node.featureIdx] <= node.threshold && node.left) {
    return predictRFTree(values, node.left);
  }
  return node.right ? predictRFTree(values, node.right) : 0;
}

export interface RandomForestModel {
  trees: RFNode[];
  featureImportances: Array<{ feature: string; importance: number }>;
  predict: (values: number[]) => { label: 'malicious' | 'benign'; confidence: number };
}

export function trainRandomForest(
  trainingVectors: Array<{ values: number[]; label: 0 | 1 }>,
  numTrees = 25,
  seed = 98765,
): RandomForestModel {
  const rng = mulberry32(seed);
  const featureCounts = new Array<number>(FEATURE_NAMES.length).fill(0);
  const trees: RFNode[] = [];

  for (let t = 0; t < numTrees; t++) {
    const boot: typeof trainingVectors = [];
    for (let i = 0; i < trainingVectors.length; i++) {
      boot.push(trainingVectors[Math.floor(rng() * trainingVectors.length)]);
    }
    trees.push(buildRFTree(boot, 0, 5, rng, featureCounts));
  }

  const totalImp = featureCounts.reduce((a, b) => a + b, 0) || 1;
  const featureImportances = FEATURE_NAMES.map((name, idx) => ({
    feature: name,
    importance: Number((featureCounts[idx] / totalImp).toFixed(3)),
  })).sort((a, b) => b.importance - a.importance);

  return {
    trees,
    featureImportances,
    predict(values: number[]) {
      let votesPos = 0;
      for (const tree of trees) {
        if (predictRFTree(values, tree) === 1) votesPos++;
      }
      const ratio = votesPos / Math.max(1, trees.length);
      return {
        label: ratio >= 0.5 ? 'malicious' : 'benign',
        confidence: Number((ratio >= 0.5 ? ratio : 1 - ratio).toFixed(3)),
      };
    },
  };
}

export function computeClassificationMetrics(
  pairs: Array<{ truth: 0 | 1; predicted: 0 | 1 }>,
): {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  fnr: number;
  accuracy: number;
} {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (const p of pairs) {
    if (p.truth === 1 && p.predicted === 1) tp++;
    else if (p.truth === 0 && p.predicted === 1) fp++;
    else if (p.truth === 0 && p.predicted === 0) tn++;
    else fn++;
  }

  const precision = tp + fp === 0 ? 0 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 0 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  const fpr = fp + tn === 0 ? 0 : fp / (fp + tn);
  const fnr = fn + tp === 0 ? 0 : fn / (fn + tp);
  const accuracy = pairs.length === 0 ? 0 : (tp + tn) / pairs.length;

  const round = (x: number) => Number(x.toFixed(3));
  return {
    tp,
    fp,
    tn,
    fn,
    precision: round(precision),
    recall: round(recall),
    f1: round(f1),
    fpr: round(fpr),
    fnr: round(fnr),
    accuracy: round(accuracy),
  };
}
