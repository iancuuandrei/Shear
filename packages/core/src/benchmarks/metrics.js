// Pure statistics shared by the browser benchmark and the independent report pipeline.
export const labels = ['positive', 'negative'];
export const outcomes = [...labels, 'abstention', 'unknown', 'unverified', 'error', 'timeout'];
const rate = (n, d) => d > 0 ? n / d : null;
const clip = (value, min, max) => Math.min(max, Math.max(min, value));
const mean = (values) => values.reduce((sum, v) => sum + v, 0) / values.length;

/** @typedef {'positive'|'negative'} Label */
/** @typedef {Label|'abstention'|'unknown'|'unverified'|'error'|'timeout'} Outcome */

export function emptyMatrix() {
  return Object.fromEntries(labels.map((label) => [
    label, Object.fromEntries(outcomes.map((outcome) => [outcome, 0])),
  ]));
}

export function pool(matrices) {
  const pooled = emptyMatrix();
  for (const matrix of matrices) {
    for (const label of labels) {
      for (const outcome of outcomes) pooled[label][outcome] += matrix[label][outcome];
    }
  }
  return pooled;
}

// Approximate the upper-tail normal quantile by inverting a normal tail approximation.
// A comparison against the standard 95% Wilson interval is in the regression suite.
function criticalValue(alpha) {
  let lo = 0;
  let hi = 12;
  for (let i = 0; i < 48; i++) {
    const z = (lo + hi) / 2;
    const t = 1 / (1 + 0.2316419 * z);
    const polynomial = t * (0.31938153 + t * (-0.356563782
      + t * (1.781477937 + t * (-1.821255978 + t * 1.330274429))));
    const tail = Math.exp(-z * z / 2) * polynomial / Math.sqrt(2 * Math.PI);
    if (tail > alpha / 2) lo = z;
    else hi = z;
  }
  return (lo + hi) / 2;
}

function wilson(n, d, z) {
  if (d === 0) return null;
  const p = n / d;
  const z2 = z * z;
  const center = p + z2 / (2 * d);
  const spread = z * Math.sqrt(p * (1 - p) / d + z2 / (4 * d * d));
  const scale = 1 + z2 / d;
  return [n === 0 ? 0 : (center - spread) / scale, n === d ? 1 : (center + spread) / scale];
}

function mccInterval(counts, n, z) {
  const [[a, A], [b, B], [c, C], [d, D]] = counts.map((cell) => wilson(cell, n, z));
  const numerator = [a * d - B * C, A * D - b * c];
  const denLo = Math.sqrt((a + b) * (a + c) * (d + b) * (d + c));
  const denHi = Math.sqrt((A + B) * (A + C) * (D + B) * (D + C));
  if (denLo === 0) return [-1, 1];
  return [
    clip(numerator[0] / (numerator[0] < 0 ? denLo : denHi), -1, 1),
    clip(numerator[1] / (numerator[1] > 0 ? denLo : denHi), -1, 1),
  ];
}

export function summarizeMatrix(matrix, alpha = 0.05) {
  const { positive: tp, negative: fn } = matrix.positive;
  const { positive: fp, negative: tn } = matrix.negative;
  const positives = Object.values(matrix.positive).reduce((a, b) => a + b, 0);
  const negatives = Object.values(matrix.negative).reduce((a, b) => a + b, 0);
  const total = positives + negatives;
  const covered = tp + tn + fp + fn;
  const counts = { total, positives, negatives, covered, correct: tp + tn, tp, tn, fp, fn };
  const z = criticalValue(alpha);
  const prop = (n, d) => ({ value: rate(n, d), interval: wilson(n, d, z) });
  const metrics = {
    allCaseAccuracy: prop(tp + tn, total),
    accuracy: prop(tp + tn, covered),
    precision: prop(tp, tp + fp),
    recall: prop(tp, tp + fn),
    specificity: prop(tn, tn + fp),
    coverage: prop(covered, total),
    positiveCoverage: prop(tp + fn, positives),
    negativeCoverage: prop(tn + fp, negatives),
  };
  for (const status of outcomes.slice(2)) {
    counts[status] = matrix.positive[status] + matrix.negative[status];
    metrics[status + 'Rate'] = prop(counts[status], total);
  }
  // F1 is the monotone transform 2J/(1+J) of positive-class Jaccard J.
  const jaccard = prop(tp, tp + fp + fn);
  metrics.f1 = {
    value: rate(2 * tp, 2 * tp + fp + fn),
    interval: jaccard.interval?.map((j) => 2 * j / (1 + j)) ?? null,
  };
  const hasBothClasses = tp + fn > 0 && tn + fp > 0;
  const zBalanced = criticalValue(alpha / 2);
  const sensitivity = wilson(tp, tp + fn, zBalanced);
  const specificity = wilson(tn, tn + fp, zBalanced);
  metrics.balancedAccuracy = {
    value: hasBothClasses ? mean([metrics.recall.value, metrics.specificity.value]) : null,
    interval: hasBothClasses ? sensitivity.map((x, i) => mean([x, specificity[i]])) : null,
  };
  const mcc = rate(tp * tn - fp * fn, Math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)));
  metrics.mcc = {
    value: mcc,
    interval: mcc === null ? null : mccInterval([tp, fp, fn, tn], covered, criticalValue(alpha / 4)),
  };
  return { counts, matrix, metrics };
}


/**
 * @param {Iterable<readonly [Label, Outcome]>} observations
 */
export function summarizeOutcomes(observations) {
  const matrix = emptyMatrix();
  for (const [truth, outcome] of observations) {
    if (!labels.includes(truth) || !outcomes.includes(outcome)) throw new Error('Invalid observed classification');
    matrix[truth][outcome]++;
  }
  return summarizeMatrix(matrix);
}

/**
 * @param {number} successes
 * @param {number} total
 */
export function proportion(successes, total, alpha = 0.05) {
  if (!Number.isSafeInteger(successes) || !Number.isSafeInteger(total) || successes < 0 || total < successes) {
    throw new Error('Invalid proportion counts');
  }
  return { value: rate(successes, total), interval: wilson(successes, total, criticalValue(alpha)) };
}
