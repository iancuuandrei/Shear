import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export function csv(rows, columns) {
  function cell(value) {
    if (value === null || value === undefined) return '';
    if (typeof value !== 'string') return String(value);
    // Keep untrusted identifiers and provenance inert when opened in a spreadsheet.
    const safe = /^[\s\uFEFF]*[=+@-]|^[\t\r\n]/u.test(value) ? "'" + value : value;
    return '"' + safe.replaceAll('"', '""') + '"';
  }
  return [columns.join(','), ...rows.map((row) => columns.map((column) => cell(row[column])).join(','))]
    .join('\r\n') + '\r\n';
}

export function metricColumns(summary) {
  return Object.fromEntries(Object.entries(summary.metrics).flatMap(([name, { value, interval }]) => [
    [name, value], [name + 'Lo95', interval?.[0]], [name + 'Hi95', interval?.[1]],
  ]));
}

export function countColumns({ counts, matrix }) {
  return {
    ...counts,
    ...Object.fromEntries(Object.entries(matrix).flatMap(([label, row]) =>
      Object.entries(row).map(([outcome, n]) => [label + 'Truth_' + outcome, n]))),
  };
}

export function reportFiles(report) {
  const metricRows = report.results.flatMap(({ tool, byDataset, pooled }) => [
    ...byDataset.map((row) => ({
      tool, scope: 'dataset', id: row.id, origin: row.origin, inference: row.inference, datasetCount: 1,
      ...countColumns(row), ...metricColumns(row),
    })),
    ...pooled.flatMap((row) => [
      { tool, scope: 'micro', id: row.origin, origin: row.origin, inference: row.inference,
        datasetCount: row.macro.datasets, ...countColumns(row.micro), ...metricColumns(row.micro) },
      { tool, scope: 'macro', id: row.origin, origin: row.origin, inference: row.inference,
        datasetCount: row.macro.datasets, ...metricColumns(row.macro) },
    ]),
  ]);
  const datasetRows = report.datasets.map(({ provenance, ...row }) => ({ ...row, ...provenance }));
  return {
    'metrics.csv': csv(metricRows, Object.keys(metricRows[0])),
    'comparisons.csv': csv(report.comparisons.map((row) => ({
      ...row, accuracyDifferenceLo95: row.accuracyDifferenceInterval?.[0],
      accuracyDifferenceHi95: row.accuracyDifferenceInterval?.[1],
    })), [
      'scope', 'id', 'inference', 'left', 'right', 'total', 'bothCorrect', 'leftOnly', 'rightOnly',
      'neitherCorrect', 'accuracyDifference', 'accuracyDifferenceLo95', 'accuracyDifferenceHi95', 'pValue', 'holmPValue',
    ]),
    'datasets.csv': csv(datasetRows, [
      'id', 'origin', 'inference', 'cases', 'caseManifestSha256', 'source', 'revision',
      'labelSource', 'selection', 'snapshotSha256',
    ]),
    'cases.csv': csv(report.cases, ['datasetId', 'origin', 'caseId', 'inputSha256', 'label', 'tool', 'outcome']),
    'report.json': JSON.stringify(report, null, 2) + '\n',
  };
}

export function writeReports(outputDir, files) {
  // Reserve a fresh directory so an old or concurrent run cannot be overwritten.
  mkdirSync(outputDir);
  for (const [filename, content] of Object.entries(files)) {
    writeFileSync(join(outputDir, filename), content, { encoding: 'utf8', flag: 'wx' });
  }
}
