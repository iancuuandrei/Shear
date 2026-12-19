/**
 * Canonical YAML deduplication, provenance preservation, and duplicate classification.
 *
 * Invariants:
 *  - NEVER modifies input bytes, comments, filenames, identifiers, or hashes to
 *    manufacture artificial uniqueness.
 *  - Always preserves original `rawSha256`, whitespace/comment-stripped `strippedSha256`,
 *    parsed canonical YAML `canonicalSha256`, and template/spec-family `specFamilySha256`.
 *  - Distinguishes:
 *      1. exact_byte_duplicate
 *      2. whitespace_comment_duplicate
 *      3. canonical_yaml_duplicate
 *      4. cross_dataset_duplicate
 *      5. conflicting_ground_truth_label
 *      6. distinct_evaluation_objective
 *      7. spec_family_near_duplicate (e.g., BadPods exec vs revshell pairs)
 */

import { parseAllDocuments } from 'yaml';
import { sha256 } from './score.mjs';

export function stripYamlCommentsAndWhitespace(text) {
  return String(text)
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((line) => {
      let inSingle = false;
      let inDouble = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === "'" && !inDouble) inSingle = !inSingle;
        else if (ch === '"' && !inSingle && line[i - 1] !== '\\') inDouble = !inDouble;
        else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
          line = line.slice(0, i);
          break;
        }
      }
      return line.trimEnd();
    })
    .filter((line) => line.trim().length > 0)
    .join('\n') + '\n';
}

function canonicalizeValue(value) {
  if (Array.isArray(value)) return value.map(canonicalizeValue);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((k) => [k, canonicalizeValue(value[k])])
    );
  }
  return value;
}

function stripIdentityFields(value) {
  if (Array.isArray(value)) return value.map(stripIdentityFields);
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      if (
        k === 'name' ||
        k === 'namespace' ||
        k === 'labels' ||
        k === 'annotations' ||
        k === 'command' ||
        k === 'args' ||
        k === 'image'
      ) {
        continue;
      }
      out[k] = stripIdentityFields(value[k]);
    }
    return out;
  }
  return value;
}

export function fingerprintYaml(content) {
  const rawSha256 = sha256(content);
  const stripped = stripYamlCommentsAndWhitespace(content);
  const strippedSha256 = sha256(stripped);
  let canonicalSha256 = strippedSha256;
  let specFamilySha256 = strippedSha256;
  let canonicalParseOk = false;
  let documentCount = 0;
  let parseError = null;

  try {
    const docs = parseAllDocuments(content)
      .map((d) => d.toJS())
      .filter((d) => d !== null && d !== undefined);
    documentCount = docs.length;
    const canonDocs = docs.map((d) => JSON.stringify(canonicalizeValue(d))).sort();
    canonicalSha256 = sha256(JSON.stringify(canonDocs));
    const specDocs = docs.map((d) => JSON.stringify(stripIdentityFields(d))).sort();
    specFamilySha256 = sha256(JSON.stringify(specDocs));
    canonicalParseOk = true;
  } catch (err) {
    parseError = err.message;
  }

  return {
    rawSha256,
    strippedSha256,
    canonicalSha256,
    specFamilySha256,
    canonicalParseOk,
    documentCount,
    parseError,
  };
}

/**
 * Deduplicate an array of observations using a specified hash key
 * (`rawSha256`, `strippedSha256`, `canonicalSha256`, or `specFamilySha256`).
 *
 * Each observation must contain:
 *   { globalId, datasetId, caseId, originalRef, objective, label, content, predictions? }
 *
 * Returns:
 *   - unique: consolidated unique records (one per hash group)
 *   - consistentUnique: unique records whose group members all share the same ground-truth label
 *   - conflicts: groups containing conflicting ground-truth labels
 *   - distinctObjectives: groups where identical inputs are evaluated against >1 distinct objective
 *   - duplicates: every non-primary (consolidated) record with full traceability to its primary representative
 *   - groups: full group-level inventory
 */
export function deduplicateObservations(observations, key = 'canonicalSha256') {
  const enriched = observations.map((obs) => {
    const fp = obs.rawSha256 && obs.canonicalSha256 ? obs : { ...obs, ...fingerprintYaml(obs.content) };
    return fp;
  });

  // Deterministic order by globalId so representative selection is order-invariant
  const sorted = [...enriched].sort((a, b) => (a.globalId < b.globalId ? -1 : Number(a.globalId > b.globalId)));

  const groupMap = new Map();
  for (const item of sorted) {
    const h = item[key];
    if (!groupMap.has(h)) groupMap.set(h, []);
    groupMap.get(h).push(item);
  }

  const unique = [];
  const consistentUnique = [];
  const conflicts = [];
  const distinctObjectives = [];
  const duplicates = [];
  const groups = [];

  for (const [groupHash, members] of groupMap.entries()) {
    const primary = members[0];
    const labels = [...new Set(members.map((m) => m.label))].sort();
    const datasets = [...new Set(members.map((m) => m.datasetId))].sort();
    const objectives = [...new Set(members.map((m) => m.objective ?? m.datasetId))].sort();
    const hasLabelConflict = labels.length > 1;
    const isCrossDataset = datasets.length > 1;
    const hasDistinctObjectives = objectives.length > 1;

    // Classify exact relationship among group members
    const rawHashes = new Set(members.map((m) => m.rawSha256));
    const strippedHashes = new Set(members.map((m) => m.strippedSha256));
    const canonHashes = new Set(members.map((m) => m.canonicalSha256));

    let matchType = 'unique';
    if (members.length > 1) {
      if (rawHashes.size === 1) matchType = 'byte_identical';
      else if (strippedHashes.size === 1) matchType = 'whitespace_or_comment_only';
      else if (canonHashes.size === 1) matchType = 'canonical_yaml_equivalent';
      else matchType = 'spec_family_near_duplicate';
    }

    // Verify whether tool predictions agree across all members of this duplicate group
    const predictionDisagreements = [];
    if (members.length > 1 && primary.predictions) {
      for (const tool of Object.keys(primary.predictions)) {
        const vals = [...new Set(members.map((m) => m.predictions?.[tool]))];
        if (vals.length > 1) {
          predictionDisagreements.push({ tool, outcomes: vals });
        }
      }
    }

    const groupRecord = {
      groupHash,
      dedupKey: key,
      size: members.length,
      matchType,
      isCrossDataset,
      hasLabelConflict,
      hasDistinctObjectives,
      labels,
      datasets,
      objectives,
      primaryGlobalId: primary.globalId,
      memberGlobalIds: members.map((m) => m.globalId),
      predictionDisagreements,
    };
    groups.push(groupRecord);

    const consolidated = {
      ...primary,
      groupSize: members.length,
      memberGlobalIds: members.map((m) => m.globalId),
      matchType,
      isCrossDataset,
      hasLabelConflict,
      hasDistinctObjectives,
    };
    unique.push(consolidated);
    if (!hasLabelConflict) consistentUnique.push(consolidated);
    else conflicts.push(groupRecord);
    if (hasDistinctObjectives) distinctObjectives.push(groupRecord);

    for (const member of members.slice(1)) {
      duplicates.push({
        duplicateGlobalId: member.globalId,
        primaryGlobalId: primary.globalId,
        datasetId: member.datasetId,
        primaryDatasetId: primary.datasetId,
        originalRef: member.originalRef,
        primaryOriginalRef: primary.originalRef,
        objective: member.objective ?? member.datasetId,
        primaryObjective: primary.objective ?? primary.datasetId,
        label: member.label,
        primaryLabel: primary.label,
        rawSha256: member.rawSha256,
        canonicalSha256: member.canonicalSha256,
        specFamilySha256: member.specFamilySha256,
        matchType,
        isCrossDataset,
        hasLabelConflict,
        hasDistinctObjectives,
      });
    }
  }

  return {
    dedupKey: key,
    originalCount: observations.length,
    uniqueCount: unique.length,
    consistentUniqueCount: consistentUnique.length,
    duplicateCount: duplicates.length,
    conflictGroupCount: conflicts.length,
    distinctObjectiveGroupCount: distinctObjectives.length,
    unique,
    consistentUnique,
    conflicts,
    distinctObjectives,
    duplicates,
    groups,
  };
}
