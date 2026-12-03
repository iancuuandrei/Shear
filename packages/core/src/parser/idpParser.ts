import type {
  AwsOrgHierarchy,
  AwsPermissionBoundary,
  AwsPolicyStatement,
  AwsScpAttachment,
  AwsScpPolicy,
  AwsSsoPermissionSetBinding,
  AzureConditionalAccessPolicy,
  CloudGuardrailBundle,
  GcpDenialCondition,
  GcpDenyPolicy,
  IdpAppMapping,
  IdpBundle,
  IdpGroupRecord,
  IdpProvider,
  IdpUserRecord,
} from '../model/types.js';
import type { SourceInput } from './k8sParser.js';

// ============================================================================
// Enterprise Identity Plane (Okta / Microsoft Entra ID SSO & PIM) &
// Cloud Policy Guardrails (AWS SCP, IAM Permission Boundaries, GCP IAM Deny)
// Pure TypeScript — ZERO node:* imports (identical Node CLI & Browser WASM)
// ============================================================================

export type IdpOrGuardrailKind =
  | 'okta'
  | 'entra-id'
  | 'aws-scp'
  | 'aws-boundary'
  | 'gcp-deny'
  | 'aws-sso';

const WILDCARD_RE_CACHE = new Map<string, RegExp>();

const PHISHING_RESISTANT_OKTA_FACTORS = new Set([
  'webauthn',
  'u2f',
  'fido2',
  'signed_nonce',
  'smartcard',
  'piv',
  'okta_fastpass',
  'hardware_token_fido2',
]);

const PHISHING_RESISTANT_ENTRA_METHODS = [
  'fido2',
  'webauthn',
  'windowshelloforbusiness',
  'x509certificate',
  'certificatebasedauth',
  'passkey',
];

const ENTRA_MFA_METHODS = [
  ...PHISHING_RESISTANT_ENTRA_METHODS,
  'microsoftauthenticator',
  'phoneauthentication',
  'softwareoath',
  'hardwareoath',
  'temporaryaccesspass',
  'sms',
  'totp',
  'push',
];

const ENTRA_SUPER_ADMIN_ROLE_IDS = new Set([
  '62e90394-69f5-4237-9190-012177145e10', // Global Administrator
  'e8611ab8-c189-46e8-94e1-60213ab1f814', // Privileged Role Administrator
]);

const ENTRA_PHISHING_RESISTANT_STRENGTH_ID = '00000000-0000-0000-0000-000000000004';

const AWS_ACCOUNT_ID_RE = /arn:aws(?:-[a-z0-9-]+)?:iam::(\d{12}):/i;

function asRec(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function asStrArr(v: unknown): string[] {
  if (Array.isArray(v)) {
    return v
      .map((x) => (typeof x === 'string' || typeof x === 'number' ? String(x).trim() : ''))
      .filter(Boolean);
  }
  if (typeof v === 'string' && v.trim()) return [v.trim()];
  return [];
}

function safeJsonParse(raw: unknown): unknown {
  if (raw && typeof raw === 'object') return raw;
  if (typeof raw !== 'string') return undefined;
  const cleaned = (raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw).trim();
  if (!cleaned) return undefined;
  try {
    return JSON.parse(cleaned);
  } catch {
    // AWS CLI/IAM APIs frequently return URL-encoded policy documents (%7B...%7D)
    if (cleaned.startsWith('%7B') || cleaned.startsWith('%7b') || cleaned.startsWith('%5B')) {
      try {
        return JSON.parse(decodeURIComponent(cleaned));
      } catch {
        return undefined;
      }
    }
    return undefined;
  }
}

function getWildcardRegex(pattern: string): RegExp {
  const key = pattern.toLowerCase();
  let re = WILDCARD_RE_CACHE.get(key);
  if (!re) {
    const escaped = key
      .replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*')
      .replace(/\?/g, '.');
    re = new RegExp(`^${escaped}$`, 'i');
    WILDCARD_RE_CACHE.set(key, re);
  }
  return re;
}

/**
 * Evaluates AWS IAM / SCP / Permission Boundary wildcard action matching
 * (case-insensitive, supporting `*`, `*:*`, prefix/suffix `*`, and `?`).
 */
export function awsActionMatches(pattern: string, action: string): boolean {
  const pat = pattern.trim().toLowerCase();
  const act = action.trim().toLowerCase();
  if (!pat || !act) return false;
  if (pat === '*' || pat === '*:*') return true;
  if (!pat.includes('*') && !pat.includes('?')) {
    return pat === act;
  }
  return getWildcardRegex(pat).test(act);
}

export interface AwsGuardrailDecision {
  verdict: 'ALLOWED' | 'BLOCKED' | 'UNKNOWN';
  reason?: string;
  policyName?: string;
  guardrailKind?: 'CLOUD_SCP_GUARDRAIL' | 'PERMISSION_BOUNDARY';
  unmodeledFeatures?: string[];
}

export interface GcpGuardrailDecision {
  verdict: 'ALLOWED' | 'BLOCKED' | 'UNKNOWN';
  reason?: string;
  policyName?: string;
  guardrailKind?: 'GCP_IAM_DENY';
  unmodeledFeatures?: string[];
}

export type ConditionalAccessEnforcementStatus =
  | 'ENFORCED_PHISHING_RESISTANT'
  | 'ENFORCED_GENERIC_MFA'
  | 'UNENFORCED'
  | 'UNKNOWN_CONDITIONAL_SCOPE';

export interface ConditionalAccessEnforcementResult {
  status: ConditionalAccessEnforcementStatus;
  matchedPolicyNames: string[];
  unmodeledConditions: string[];
}

type TriState = 'TRUE' | 'FALSE' | 'UNKNOWN';

const AWS_NEG_PRINCIPAL_OPS = new Set([
  'arnnotequals',
  'arnnotlike',
  'stringnotequals',
  'stringnotlike',
]);

const AWS_WILD_NEG_PRINCIPAL_OPS = new Set(['arnnotlike', 'stringnotlike']);

function extractAwsAccountId(arnOrName: string): string | null {
  const m = AWS_ACCOUNT_ID_RE.exec(arnOrName);
  return m ? m[1] : null;
}

function extractAwsShortRoleName(arnOrName: string): string {
  const trimmed = arnOrName.trim();
  const slashIdx = trimmed.lastIndexOf('/');
  return slashIdx >= 0 ? trimmed.slice(slashIdx + 1) : trimmed;
}

function isConcreteAwsPrincipal(roleNameOrArn: string | undefined): roleNameOrArn is string {
  if (!roleNameOrArn) return false;
  const trimmed = roleNameOrArn.trim();
  return Boolean(trimmed && trimmed !== '*' && trimmed !== '*:*');
}

function awsRoleRefMatchesStrict(
  patternRef: string,
  concreteRoleRef: string,
  allowWildcards = true
): boolean {
  const pTrim = patternRef.trim();
  const tTrim = concreteRoleRef.trim();
  if (!pTrim || !tTrim || tTrim === '*' || tTrim === '*:*') return false;
  if (allowWildcards && (pTrim === '*' || pTrim === '*:*')) return true;
  if (pTrim.toLowerCase() === tTrim.toLowerCase()) return true;

  // If both specify real (non-placeholder) 12-digit AWS account IDs, they must agree
  const pAcct = extractAwsAccountId(pTrim);
  const tAcct = extractAwsAccountId(tTrim);
  if (
    pAcct &&
    tAcct &&
    pAcct !== '000000000000' &&
    tAcct !== '000000000000' &&
    pAcct !== tAcct
  ) {
    return false;
  }

  const pShort = extractAwsShortRoleName(pTrim).toLowerCase();
  const tShort = extractAwsShortRoleName(tTrim).toLowerCase();
  if (!pTrim.includes('*') && !pTrim.includes('?')) {
    if (pShort === tShort) return true;
    return false;
  }
  if (allowWildcards) {
    return getWildcardRegex(pTrim).test(tTrim) || getWildcardRegex(pShort).test(tShort);
  }
  return false;
}

function isBroadWildcardAwsResource(res: string): boolean {
  const trimmed = res.trim();
  return trimmed === '*' || trimmed === '*:*';
}

function awsResourceMatches(pattern: string, targetResourceArn: string): boolean {
  const pat = pattern.trim();
  const tgt = targetResourceArn.trim();
  if (!pat || !tgt) return false;
  if (isBroadWildcardAwsResource(pat)) return true;
  if (!pat.includes('*') && !pat.includes('?')) {
    return pat.toLowerCase() === tgt.toLowerCase();
  }
  return getWildcardRegex(pat).test(tgt);
}

function statementMatchesAwsAction(stmt: AwsPolicyStatement, action: string): boolean {
  if (stmt.actions && stmt.actions.length > 0) {
    return stmt.actions.some((pat) => awsActionMatches(pat, action));
  }
  if (stmt.notActions && stmt.notActions.length > 0) {
    return !stmt.notActions.some((pat) => awsActionMatches(pat, action));
  }
  return false;
}

function evaluateAwsResourceMatch(
  stmt: AwsPolicyStatement,
  targetResourceArn?: string
): TriState {
  const hasConcreteTarget = Boolean(
    targetResourceArn &&
      targetResourceArn.trim() &&
      targetResourceArn.trim() !== '*' &&
      targetResourceArn.trim() !== '*:*'
  );
  const hasNotResources = Boolean(stmt.notResources && stmt.notResources.length > 0);
  const hasResources = Boolean(stmt.resources && stmt.resources.length > 0);

  if (hasConcreteTarget) {
    const tgt = targetResourceArn!.trim();
    if (hasNotResources) {
      const excluded = stmt.notResources!.some((nr) => awsResourceMatches(nr, tgt));
      return excluded ? 'FALSE' : 'TRUE';
    }
    if (!hasResources) return 'TRUE';
    return stmt.resources.some((r) => awsResourceMatches(r, tgt)) ? 'TRUE' : 'FALSE';
  }

  // No concrete target resource ARN supplied
  if (hasNotResources) {
    if (stmt.notResources!.some((nr) => isBroadWildcardAwsResource(nr))) {
      return 'FALSE';
    }
    // Excludes a narrow subset of resources, so without targetResourceArn match is unknown
    return 'UNKNOWN';
  }

  if (!hasResources) return 'TRUE';
  if (stmt.resources.some((r) => isBroadWildcardAwsResource(r))) {
    return 'TRUE';
  }
  // Statement resource is narrow (not `*` / `*:*`) and targetResourceArn is absent
  return 'UNKNOWN';
}

function evaluateAwsConditions(
  stmt: AwsPolicyStatement,
  concreteRole?: string
): { state: TriState; unmodeled: string[] } {
  if (!stmt.conditions || Object.keys(stmt.conditions).length === 0) {
    return { state: 'TRUE', unmodeled: [] };
  }

  const unmodeled: string[] = [];
  let hasUnknown = false;

  for (const [rawOp, block] of Object.entries(stmt.conditions)) {
    if (!block || typeof block !== 'object') continue;
    const opLow = rawOp.trim().toLowerCase();
    for (const [condKey, condVal] of Object.entries(block)) {
      const keyLow = condKey.trim().toLowerCase();
      if (AWS_NEG_PRINCIPAL_OPS.has(opLow) && keyLow === 'aws:principalarn') {
        if (!concreteRole) {
          hasUnknown = true;
          unmodeled.push(`aws-condition:${rawOp}:${condKey}:no-concrete-principal`);
          continue;
        }
        const vals = Array.isArray(condVal) ? condVal : [condVal];
        const allowWild = AWS_WILD_NEG_PRINCIPAL_OPS.has(opLow);
        const matchesExempt = vals.some((exemptPat) =>
          awsRoleRefMatchesStrict(String(exemptPat), concreteRole, allowWild)
        );
        if (matchesExempt) {
          // Negative condition is FALSE -> short-circuit AND to FALSE (role is exempt!)
          return { state: 'FALSE', unmodeled: [] };
        }
      } else {
        hasUnknown = true;
        unmodeled.push(`aws-condition:${rawOp}:${condKey}`);
      }
    }
  }

  return hasUnknown
    ? { state: 'UNKNOWN', unmodeled }
    : { state: 'TRUE', unmodeled: [] };
}

function evaluateAwsStatementMatch(
  stmt: AwsPolicyStatement,
  action: string,
  concreteRole?: string,
  targetResourceArn?: string
): { state: TriState; unmodeled: string[] } {
  if (!statementMatchesAwsAction(stmt, action)) {
    return { state: 'FALSE', unmodeled: [] };
  }
  const resState = evaluateAwsResourceMatch(stmt, targetResourceArn);
  if (resState === 'FALSE') {
    return { state: 'FALSE', unmodeled: [] };
  }
  const condRes = evaluateAwsConditions(stmt, concreteRole);
  if (condRes.state === 'FALSE') {
    return { state: 'FALSE', unmodeled: [] };
  }
  if (resState === 'TRUE' && condRes.state === 'TRUE') {
    return { state: 'TRUE', unmodeled: [] };
  }
  const unmodeled = [...condRes.unmodeled];
  if (resState === 'UNKNOWN') {
    unmodeled.push('aws-narrow-resource-unscoped');
  }
  return { state: 'UNKNOWN', unmodeled };
}

function isOrgBroadTarget(target: string): boolean {
  const t = target.trim().toLowerCase();
  return t === '*' || t === 'all' || t === 'root' || t.startsWith('r-');
}

function evaluateScpGroupAllowUnion(
  scpsAtLevel: AwsScpPolicy[],
  action: string,
  concreteRole: string | undefined,
  targetResourceArn: string | undefined,
  completeScpExport: boolean,
  levelLabel: string
): {
  verdict: 'ALLOWED' | 'BLOCKED' | 'UNKNOWN';
  policyName?: string;
  reason?: string;
  unmodeled: string[];
} {
  const nonEmptyScps = scpsAtLevel.filter((s) => s.statements.length > 0);
  if (nonEmptyScps.length === 0) {
    if (completeScpExport) {
      return {
        verdict: 'BLOCKED',
        policyName: `ImplicitDeny@${levelLabel}`,
        reason: `Complete SCP export has no SCP attached at ${levelLabel} allowing ${action}.`,
        unmodeled: [],
      };
    }
    return { verdict: 'ALLOWED', unmodeled: [] };
  }

  let hasAnyAllowStmt = false;
  let hasUnknownAllow = false;
  let unknownPolicyName: string | undefined;
  const unmodeled: string[] = [];

  for (const scp of nonEmptyScps) {
    for (const stmt of scp.statements) {
      if (stmt.effect !== 'Allow') continue;
      hasAnyAllowStmt = true;
      const m = evaluateAwsStatementMatch(stmt, action, concreteRole, targetResourceArn);
      if (m.state === 'TRUE') {
        return { verdict: 'ALLOWED', unmodeled: [] };
      }
      if (m.state === 'UNKNOWN') {
        hasUnknownAllow = true;
        if (!unknownPolicyName) unknownPolicyName = scp.name || scp.id;
        unmodeled.push(...m.unmodeled);
      }
    }
  }

  if (hasUnknownAllow) {
    return {
      verdict: 'UNKNOWN',
      policyName: unknownPolicyName ?? (nonEmptyScps[0].name || nonEmptyScps[0].id),
      reason: `Allow statements at ${levelLabel} for ${action} depend on unmodeled conditions or narrow resource scope.`,
      unmodeled,
    };
  }

  if (hasAnyAllowStmt || completeScpExport) {
    const denyingName =
      nonEmptyScps.find((s) => s.statements.some((st) => st.effect === 'Allow'))?.name ??
      nonEmptyScps[0].name ??
      nonEmptyScps[0].id;
    return {
      verdict: 'BLOCKED',
      policyName: denyingName,
      reason: `No attached SCP at ${levelLabel} allows ${action} (implicit AWS Organizations SCP deny).`,
      unmodeled: [],
    };
  }

  // Partial export with only Deny-only SCPs attached at this level (default FullAWSAccess not exported)
  return { verdict: 'ALLOWED', unmodeled: [] };
}

/**
 * Tri-state AWS Organizations SCP & IAM Permission Boundary evaluator (`ALLOWED | BLOCKED | UNKNOWN`):
 * - Respects management account & `aws-service-role` SCP exemptions (while still enforcing Permission Boundaries).
 * - Supports `Action`/`NotAction`, `Resource`/`NotResource`, and tri-state `Condition` evaluation.
 * - Evaluates AWS Organizations hierarchy with union-of-allows per level and intersection across levels
 *   (fixing co-attached `FullAWSAccess` + narrow allowlist false-denies and mixed Allow+Deny SCPs).
 * - Returns `'UNKNOWN'` when conditions, narrow resources (without `targetResourceArn`), or missing
 *   account IDs prevent proving an unconditional deny.
 */
export function evaluateAwsGuardrailsV2(
  action: string,
  roleNameOrArn: string | undefined,
  guardrails: CloudGuardrailBundle,
  targetResourceArn?: string,
  accountIdHint?: string
): AwsGuardrailDecision {
  const concreteRole = isConcreteAwsPrincipal(roleNameOrArn) ? roleNameOrArn.trim() : undefined;
  const rawHint =
    typeof accountIdHint === 'string' && /^\d{12}$/.test(accountIdHint.trim())
      ? accountIdHint.trim()
      : null;
  const roleAcct =
    (concreteRole ? extractAwsAccountId(concreteRole) : null) ?? rawHint;
  const hasRealAccountId = Boolean(roleAcct && roleAcct !== '000000000000');

  const orgHierarchy = guardrails.awsOrgHierarchy;
  const isManagementAccount = Boolean(
    hasRealAccountId &&
      orgHierarchy?.managementAccountId &&
      roleAcct === orgHierarchy.managementAccountId.trim()
  );
  const isServiceLinkedRole = Boolean(
    concreteRole && /:role\/aws-service-role\//i.test(concreteRole)
  );
  const exemptFromScps = isManagementAccount || isServiceLinkedRole;

  let unknownDecision: AwsGuardrailDecision | undefined;
  const recordUnknown = (
    guardrailKind: 'CLOUD_SCP_GUARDRAIL' | 'PERMISSION_BOUNDARY',
    policyName: string,
    reason: string,
    features: string[]
  ) => {
    if (!unknownDecision) {
      unknownDecision = {
        verdict: 'UNKNOWN',
        guardrailKind,
        policyName,
        reason,
        unmodeledFeatures: [...new Set(features)],
      };
    } else {
      const merged = new Set([...(unknownDecision.unmodeledFeatures ?? []), ...features]);
      unknownDecision.unmodeledFeatures = [...merged];
    }
  };

  // 1. Evaluate AWS Organizations SCPs (unless management account or service-linked role)
  if (!exemptFromScps && guardrails.awsScps.length > 0) {
    const hierarchyLevels =
      hasRealAccountId && orgHierarchy?.accountPaths
        ? orgHierarchy.accountPaths[roleAcct!]
        : undefined;

    if (hierarchyLevels && hierarchyLevels.length > 0) {
      // --- Hierarchical AWS Organizations Evaluation ---
      const rootIdLow = (orgHierarchy?.rootId || hierarchyLevels[0]).trim().toLowerCase();
      const completeExport = orgHierarchy?.completeScpExport === true;

      const getScpsAtTarget = (targetId: string): AwsScpPolicy[] => {
        const tgtLow = targetId.trim().toLowerCase();
        return guardrails.awsScps.filter((scp) => {
          if (scp.attachments && scp.attachments.length > 0) {
            return scp.attachments.some((a) => a.targetId.trim().toLowerCase() === tgtLow);
          }
          const targets =
            scp.targetAccounts && scp.targetAccounts.length > 0 ? scp.targetAccounts : ['*'];
          return targets.some((t) => {
            const tl = t.trim().toLowerCase();
            if (tl === tgtLow) return true;
            if (tgtLow === rootIdLow && (tl === '*' || tl === 'all' || tl === 'root')) {
              return true;
            }
            return false;
          });
        });
      };

      // Step 1a: Explicit Deny across ALL hierarchy levels
      for (const levelId of hierarchyLevels) {
        for (const scp of getScpsAtTarget(levelId)) {
          for (const stmt of scp.statements) {
            if (stmt.effect !== 'Deny') continue;
            const m = evaluateAwsStatementMatch(stmt, action, concreteRole, targetResourceArn);
            if (m.state === 'TRUE') {
              return {
                verdict: 'BLOCKED',
                guardrailKind: 'CLOUD_SCP_GUARDRAIL',
                policyName: scp.name || scp.id,
                reason: `AWS SCP "${scp.name || scp.id}" at ${levelId} explicitly denies ${action}.`,
              };
            }
            if (m.state === 'UNKNOWN') {
              recordUnknown(
                'CLOUD_SCP_GUARDRAIL',
                scp.name || scp.id,
                `AWS SCP "${scp.name || scp.id}" at ${levelId} has conditional or resource-scoped Deny on ${action}.`,
                m.unmodeled
              );
            }
          }
        }
      }

      // Step 1b: Allow union per level, intersected across all hierarchy levels
      for (const levelId of hierarchyLevels) {
        const levelAllow = evaluateScpGroupAllowUnion(
          getScpsAtTarget(levelId),
          action,
          concreteRole,
          targetResourceArn,
          completeExport,
          levelId
        );
        if (levelAllow.verdict === 'BLOCKED') {
          return {
            verdict: 'BLOCKED',
            guardrailKind: 'CLOUD_SCP_GUARDRAIL',
            policyName: levelAllow.policyName ?? `ImplicitDeny@${levelId}`,
            reason: levelAllow.reason,
          };
        }
        if (levelAllow.verdict === 'UNKNOWN') {
          recordUnknown(
            'CLOUD_SCP_GUARDRAIL',
            levelAllow.policyName ?? `Scp@${levelId}`,
            levelAllow.reason ?? `Unmodeled SCP Allow evaluation at ${levelId}.`,
            levelAllow.unmodeled
          );
        }
      }
    } else {
      // --- Flat / Legacy SCP Evaluation (grouped by attachment target) ---
      const definiteGroups = new Map<string, AwsScpPolicy[]>();
      const uncertainScopeScps: Array<{ scp: AwsScpPolicy; feature: string }> = [];

      const addToGroup = (key: string, scp: AwsScpPolicy) => {
        let list = definiteGroups.get(key);
        if (!list) {
          list = [];
          definiteGroups.set(key, list);
        }
        if (!list.includes(scp)) list.push(scp);
      };

      for (const scp of guardrails.awsScps) {
        if (scp.statements.length === 0) continue;
        const targetIds =
          scp.attachments && scp.attachments.length > 0
            ? scp.attachments.map((a) => a.targetId.trim())
            : scp.targetAccounts && scp.targetAccounts.length > 0
              ? scp.targetAccounts.map((t) => t.trim())
              : ['*'];

        let matchedDefinite = false;
        let hasOuTarget = false;
        let hasAccountTarget = false;

        for (const rawT of targetIds) {
          const tl = rawT.toLowerCase();
          if (isOrgBroadTarget(rawT)) {
            const key = tl.startsWith('r-') ? `root:${tl}` : 'org:root';
            addToGroup(key, scp);
            matchedDefinite = true;
          } else if (/^\d{12}$/.test(tl)) {
            hasAccountTarget = true;
            if (hasRealAccountId && tl === roleAcct) {
              addToGroup(`account:${tl}`, scp);
              matchedDefinite = true;
            }
          } else if (tl.startsWith('ou-')) {
            hasOuTarget = true;
          } else if (hasRealAccountId && tl === roleAcct) {
            addToGroup(`target:${tl}`, scp);
            matchedDefinite = true;
          }
        }

        if (!matchedDefinite) {
          if (!hasRealAccountId && (hasAccountTarget || hasOuTarget)) {
            uncertainScopeScps.push({
              scp,
              feature: hasOuTarget ? 'aws-ou-hierarchy-unknown' : 'aws-account-id-unknown',
            });
          } else if (hasRealAccountId && hasOuTarget) {
            uncertainScopeScps.push({
              scp,
              feature: 'aws-ou-hierarchy-unknown',
            });
          }
        }
      }

      // Step 1a: Explicit Deny across all definite applicable SCPs
      const seenDefinite = new Set<AwsScpPolicy>();
      for (const groupScps of definiteGroups.values()) {
        for (const scp of groupScps) {
          if (seenDefinite.has(scp)) continue;
          seenDefinite.add(scp);
          for (const stmt of scp.statements) {
            if (stmt.effect !== 'Deny') continue;
            const m = evaluateAwsStatementMatch(stmt, action, concreteRole, targetResourceArn);
            if (m.state === 'TRUE') {
              return {
                verdict: 'BLOCKED',
                guardrailKind: 'CLOUD_SCP_GUARDRAIL',
                policyName: scp.name || scp.id,
                reason: `AWS SCP "${scp.name || scp.id}" explicitly denies ${action}.`,
              };
            }
            if (m.state === 'UNKNOWN') {
              recordUnknown(
                'CLOUD_SCP_GUARDRAIL',
                scp.name || scp.id,
                `AWS SCP "${scp.name || scp.id}" has conditional or resource-scoped Deny on ${action}.`,
                m.unmodeled
              );
            }
          }
        }
      }

      // Step 1b: Allow union per attachment target group, intersected across groups
      for (const [targetKey, groupScps] of definiteGroups.entries()) {
        const allowRes = evaluateScpGroupAllowUnion(
          groupScps,
          action,
          concreteRole,
          targetResourceArn,
          false,
          targetKey
        );
        if (allowRes.verdict === 'BLOCKED') {
          return {
            verdict: 'BLOCKED',
            guardrailKind: 'CLOUD_SCP_GUARDRAIL',
            policyName: allowRes.policyName ?? (groupScps[0].name || groupScps[0].id),
            reason: allowRes.reason,
          };
        }
        if (allowRes.verdict === 'UNKNOWN') {
          recordUnknown(
            'CLOUD_SCP_GUARDRAIL',
            allowRes.policyName ?? (groupScps[0].name || groupScps[0].id),
            allowRes.reason ?? `Unmodeled SCP Allow evaluation at ${targetKey}.`,
            allowRes.unmodeled
          );
        }
      }

      // Step 1c: Account-scoped / OU-scoped SCPs whose applicability could not be resolved
      for (const { scp, feature } of uncertainScopeScps) {
        let couldDeny = false;
        const features = [feature];
        for (const stmt of scp.statements) {
          if (stmt.effect !== 'Deny') continue;
          const m = evaluateAwsStatementMatch(stmt, action, concreteRole, targetResourceArn);
          if (m.state === 'TRUE' || m.state === 'UNKNOWN') {
            couldDeny = true;
            features.push(...m.unmodeled);
          }
        }
        if (!couldDeny && scp.statements.some((s) => s.effect === 'Allow')) {
          const allowCheck = evaluateScpGroupAllowUnion(
            [scp],
            action,
            concreteRole,
            targetResourceArn,
            false,
            scp.name || scp.id
          );
          if (allowCheck.verdict !== 'ALLOWED') {
            couldDeny = true;
            features.push(...allowCheck.unmodeled);
          }
        }
        if (couldDeny) {
          recordUnknown(
            'CLOUD_SCP_GUARDRAIL',
            scp.name || scp.id,
            `AWS SCP "${scp.name || scp.id}" is scoped to specific accounts/OUs that cannot be matched without a concrete 12-digit account ID or Org hierarchy.`,
            features
          );
        }
      }
    }
  }

  // 2. Evaluate attached AWS IAM Permission Boundaries (even for management account / service-linked roles)
  if (concreteRole) {
    for (const boundary of guardrails.awsPermissionBoundaries) {
      if (!awsRoleRefMatchesStrict(boundary.roleNameOrArn, concreteRole, true)) continue;

      // Explicit Deny in boundary overrides Allow
      for (const stmt of boundary.statements) {
        if (stmt.effect !== 'Deny') continue;
        const m = evaluateAwsStatementMatch(stmt, action, concreteRole, targetResourceArn);
        if (m.state === 'TRUE') {
          return {
            verdict: 'BLOCKED',
            guardrailKind: 'PERMISSION_BOUNDARY',
            policyName: boundary.policyName,
            reason: `AWS IAM Permission Boundary "${boundary.policyName}" explicitly denies ${action}.`,
          };
        }
        if (m.state === 'UNKNOWN') {
          recordUnknown(
            'PERMISSION_BOUNDARY',
            boundary.policyName,
            `AWS IAM Permission Boundary "${boundary.policyName}" has conditional or resource-scoped Deny on ${action}.`,
            m.unmodeled
          );
        }
      }

      // Boundary acts as an allow-ceiling: action MUST be explicitly Allowed
      let allowState: TriState = 'FALSE';
      const allowUnmodeled: string[] = [];
      for (const stmt of boundary.statements) {
        if (stmt.effect !== 'Allow') continue;
        const m = evaluateAwsStatementMatch(stmt, action, concreteRole, targetResourceArn);
        if (m.state === 'TRUE') {
          allowState = 'TRUE';
          break;
        }
        if (m.state === 'UNKNOWN') {
          allowState = 'UNKNOWN';
          allowUnmodeled.push(...m.unmodeled);
        }
      }

      if (allowState === 'FALSE') {
        return {
          verdict: 'BLOCKED',
          guardrailKind: 'PERMISSION_BOUNDARY',
          policyName: boundary.policyName,
          reason: `AWS IAM Permission Boundary "${boundary.policyName}" does not allow ${action}.`,
        };
      }
      if (allowState === 'UNKNOWN') {
        recordUnknown(
          'PERMISSION_BOUNDARY',
          boundary.policyName,
          `AWS IAM Permission Boundary "${boundary.policyName}" allows ${action} only under unmodeled conditions or narrow resource scope.`,
          allowUnmodeled
        );
      }
    }
  }

  if (unknownDecision) {
    return unknownDecision;
  }

  return { verdict: 'ALLOWED' };
}

/**
 * Backwards-compatible wrapper over `evaluateAwsGuardrailsV2`.
 * Returns `allowed: false` ONLY when `evaluateAwsGuardrailsV2` proves `verdict === 'BLOCKED'`.
 */
export function evaluateAwsGuardrails(
  action: string,
  roleNameOrArn: string,
  guardrails: CloudGuardrailBundle,
  targetResourceArn?: string
): {
  allowed: boolean;
  blockedBy?: { kind: 'CLOUD_SCP_GUARDRAIL' | 'PERMISSION_BOUNDARY'; policyName: string };
} {
  const decision = evaluateAwsGuardrailsV2(action, roleNameOrArn, guardrails, targetResourceArn);
  if (decision.verdict === 'BLOCKED' && decision.guardrailKind && decision.policyName) {
    return {
      allowed: false,
      blockedBy: {
        kind: decision.guardrailKind,
        policyName: decision.policyName,
      },
    };
  }
  return { allowed: true };
}

/**
 * Normalizes GCP permissions across both traditional (`iam.serviceAccountKeys.create`,
 * `resourcemanager.projects.setIamPolicy`) and IAM v2 Deny FQDN (`iam.googleapis.com/serviceAccountKeys.create`,
 * `cloudresourcemanager.googleapis.com/projects.setIamPolicy`) formats.
 */
function normalizeGcpPermission(perm: string): string {
  const low = perm.trim().toLowerCase();
  if (!low) return '';
  const fqdnMatch = /^([a-z0-9-]+)\.googleapis\.com\/(.+)$/i.exec(low);
  if (fqdnMatch) {
    const svc = fqdnMatch[1] === 'cloudresourcemanager' ? 'resourcemanager' : fqdnMatch[1];
    return `${svc}.${fqdnMatch[2]}`;
  }
  return low;
}

function gcpPermissionMatches(deniedPattern: string, targetPerm: string): boolean {
  const pat = normalizeGcpPermission(deniedPattern);
  const tgt = normalizeGcpPermission(targetPerm);
  if (!pat || !tgt) return false;
  if (pat === '*' || pat === tgt) return true;
  if (pat.includes('*') || pat.includes('?')) {
    return getWildcardRegex(pat).test(tgt);
  }
  return false;
}

function normalizeGcpPrincipalToken(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return '';
  // Strip common KubeCut / Terraform / GCP v2 wrappers to core email or identity identifier
  const noPrefix = trimmed
    .replace(/^cloud:gcp:(?:sa|user|group):/, '')
    .replace(/^cloud:/, '')
    .replace(/^(?:serviceaccount|user|group):/, '');
  const v2Sa = /\/serviceaccounts\/([^/\s]+)$/.exec(noPrefix);
  if (v2Sa) return v2Sa[1];
  const v2Group = /^principalset:\/\/goog\/group\/([^/\s]+)$/.exec(noPrefix);
  if (v2Group) return v2Group[1];
  const v2Subject = /\/subject\/([^/\s]+)$/.exec(noPrefix);
  if (v2Subject) return v2Subject[1];
  return noPrefix;
}

function gcpPrincipalMatches(policyPrincipal: string, targetPrincipal: string): boolean {
  const pat = policyPrincipal.trim().toLowerCase();
  const tgtRaw = targetPrincipal.trim().toLowerCase();
  if (!pat || !tgtRaw) return false;

  if (
    pat === '*' ||
    pat === 'allusers' ||
    pat === 'allauthenticatedusers' ||
    pat === 'principalset://goog/public:all'
  ) {
    return true;
  }
  if (pat === tgtRaw) return true;

  const patCore = normalizeGcpPrincipalToken(pat);
  const tgtCore = normalizeGcpPrincipalToken(tgtRaw);
  if (patCore && tgtCore && patCore === tgtCore) return true;

  if (pat.includes('*') || pat.includes('?')) {
    return getWildcardRegex(pat).test(tgtRaw) || getWildcardRegex(patCore).test(tgtCore);
  }
  return false;
}

function decodeGcpResourceSegment(raw: string): string {
  let decoded = raw.trim();
  if (decoded.includes('%')) {
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      // Keep original string if percent-encoding is malformed
    }
  }
  return decoded;
}

function normalizeGcpResourcePath(raw: string): string {
  const decoded = decodeGcpResourceSegment(raw).trim();
  if (!decoded) return '';
  const low = decoded.toLowerCase();
  if (low === '*' || low === 'organizations/*' || low === 'organization/*') {
    return 'organizations/*';
  }
  // Extract canonical `<organizations|folders|projects>/<id>` from IAM v2 attachment names
  // e.g. `policies/cloudresourcemanager.googleapis.com/projects/prod/denypolicies/p1` -> `projects/prod`
  const canonicalMatch = /(?:^|\/)(organizations|folders|projects)\/([^/?#\s]+)/i.exec(decoded);
  if (canonicalMatch) {
    return `${canonicalMatch[1].toLowerCase()}/${canonicalMatch[2].toLowerCase()}`;
  }
  return low;
}

function extractTenantId(
  rec: Record<string, unknown> | undefined,
  provider: IdpProvider
): string | undefined {
  if (!rec) return undefined;
  const raw =
    rec.tenantId ??
    rec.tenant_id ??
    rec.directoryId ??
    rec.directory_id ??
    rec.organizationId ??
    rec.orgId ??
    (provider === 'okta' ? rec.oktaDomain ?? rec.orgUrl ?? rec.issuer : rec.issuer);
  if (typeof raw === 'string' && raw.trim()) {
    return raw.trim();
  }
  return undefined;
}

export function normalizeIdpTenantId(tenantId: string | undefined): string {
  if (!tenantId) return '';
  return tenantId
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/+$/, '');
}

function normalizeIdpProviderName(provider: string | undefined): IdpProvider | '' {
  const low = (provider ?? '').trim().toLowerCase();
  if (low === 'okta') return 'okta';
  if (low === 'entra-id' || low === 'entra' || low === 'azure-ad' || low === 'azuread') {
    return 'entra-id';
  }
  return '';
}

export function inferConditionalAccessPolicyProvider(
  policy: AzureConditionalAccessPolicy
): IdpProvider {
  const explicit = normalizeIdpProviderName(policy.provider);
  if (explicit) {
    return explicit;
  }
  if (
    policy.unmodeledConditions?.some((c) => c.toLowerCase().startsWith('okta:')) ||
    /^okta[-_:/]/i.test(policy.id) ||
    /\bokta\b/i.test(policy.sourceFile)
  ) {
    return 'okta';
  }
  return 'entra-id';
}

export function policyMatchesUserScope(
  policy: AzureConditionalAccessPolicy,
  user: IdpUserRecord,
  options?: { bridgedTenantIds?: ReadonlySet<string> }
): boolean {
  const policyProvider = inferConditionalAccessPolicyProvider(policy);
  const userProvider = normalizeIdpProviderName(user.provider);
  if (!userProvider || policyProvider !== userProvider) {
    return false;
  }
  const policyTenant = normalizeIdpTenantId(policy.tenantId);
  const userTenant = normalizeIdpTenantId(user.tenantId);
  if (policyTenant && userTenant && policyTenant !== userTenant) {
    if (!options?.bridgedTenantIds?.has(policyTenant)) {
      return false;
    }
  }
  return true;
}

function lookupRecordCaseInsensitive<T>(
  map: Record<string, T> | undefined,
  keys: string[]
): T | undefined {
  if (!map) return undefined;
  for (const k of keys) {
    if (!k) continue;
    if (k in map) return map[k];
  }
  const lowered = new Set(keys.filter(Boolean).map((k) => k.toLowerCase()));
  for (const [mk, mv] of Object.entries(map)) {
    if (lowered.has(mk.toLowerCase())) return mv;
  }
  return undefined;
}

function evaluateGcpResourceScope(
  policyTargetResource: string,
  targetResource: string | undefined,
  hierarchy: Record<string, string[]> | undefined
): 'MATCH' | 'NO_MATCH' | 'UNKNOWN' {
  const polRes = normalizeGcpResourcePath(policyTargetResource);
  if (!polRes || polRes === '*' || polRes === 'organizations/*') {
    return 'MATCH';
  }

  const tgtRes = targetResource ? normalizeGcpResourcePath(targetResource) : '';
  if (!tgtRes) {
    // Policy is project/folder/specific-org scoped, but targetResource is unknown
    return 'UNKNOWN';
  }

  if (polRes === tgtRes) {
    return 'MATCH';
  }

  const ancestors = lookupRecordCaseInsensitive(hierarchy, [targetResource!, tgtRes]);
  if (ancestors && ancestors.length > 0) {
    const normAncestors = ancestors.map((a) => normalizeGcpResourcePath(a));
    return normAncestors.includes(polRes) ? 'MATCH' : 'NO_MATCH';
  }

  // Without a hierarchy entry for tgtRes:
  if (polRes.startsWith('projects/') && tgtRes.startsWith('projects/')) {
    // Disjoint concrete GCP projects never inherit from each other
    return 'NO_MATCH';
  }
  if (
    polRes.startsWith('projects/') &&
    (tgtRes.startsWith('folders/') || tgtRes.startsWith('organizations/'))
  ) {
    // A project-scoped deny never covers a parent folder or organization
    return 'NO_MATCH';
  }
  if (polRes.startsWith('folders/') || polRes.startsWith('organizations/')) {
    // Folder or specific-org policy without ancestry proof for tgtRes -> UNKNOWN
    return 'UNKNOWN';
  }
  return 'UNKNOWN';
}

function isGcpGroupOrWifPrincipalSet(entry: string): boolean {
  const low = entry.trim().toLowerCase();
  if (!low || low === 'principalset://goog/public:all') return false;
  return (
    low.startsWith('principalset://goog/group/') ||
    low.startsWith('principalset://iam.googleapis.com/') ||
    low.startsWith('principalset://goog/cloudidentitycustomerid/') ||
    low.startsWith('group:')
  );
}

const GCP_CEL_MATCH_TAG_RE =
  /^(!)?\s*resource\.matchTag(?:Id)?\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*\)$/;

function evaluateGcpDenialCondition(
  cond: GcpDenialCondition | undefined,
  targetResource: string | undefined,
  resourceTags: Record<string, Record<string, string>> | undefined
): { state: TriState; unmodeled?: string } {
  if (!cond || !cond.expression || !cond.expression.trim()) {
    return { state: 'TRUE' };
  }
  const expr = cond.expression.trim();
  const exprLow = expr.toLowerCase();
  if (exprLow === 'true') return { state: 'TRUE' };
  if (exprLow === 'false') return { state: 'FALSE' };

  const tagMatch = GCP_CEL_MATCH_TAG_RE.exec(expr);
  if (tagMatch) {
    const negated = Boolean(tagMatch[1]);
    const tagKey = tagMatch[2];
    const tagVal = tagMatch[3];
    const tgtNorm = targetResource ? normalizeGcpResourcePath(targetResource) : '';
    const tags = tgtNorm
      ? lookupRecordCaseInsensitive(resourceTags, [targetResource!, tgtNorm])
      : undefined;
    if (tags) {
      const actual = tags[tagKey];
      const matched = actual !== undefined && actual === tagVal;
      const holds = negated ? !matched : matched;
      return { state: holds ? 'TRUE' : 'FALSE' };
    }
    return { state: 'UNKNOWN', unmodeled: 'gcp-cel-denialCondition' };
  }

  return { state: 'UNKNOWN', unmodeled: 'gcp-cel-denialCondition' };
}

/**
 * Tri-state GCP IAM v2 Deny Policy evaluator (`ALLOWED | BLOCKED | UNKNOWN`):
 * - Enforces resource ancestry (`organizations/*`, `folders/*`, `projects/*`) via `gcpResourceHierarchy`.
 * - Evaluates `deniedPermissions` minus `exceptionPermissions`.
 * - Resolves `gcpPrincipalGroups` for group exemptions and returns `'UNKNOWN'` on unresolved group/WIF sets.
 * - Evaluates CEL `denialCondition` (`true`/`false`, `resource.matchTag`, or `'UNKNOWN'` on unmodeled CEL).
 */
export function evaluateGcpDenyGuardrailV2(
  permission: string,
  principal: string,
  guardrails: CloudGuardrailBundle,
  targetResource?: string
): GcpGuardrailDecision {
  const normPrincipal = normalizeGcpPrincipalToken(principal);
  const rawGroups = lookupRecordCaseInsensitive(guardrails.gcpPrincipalGroups, [
    principal,
    normPrincipal,
    `serviceAccount:${normPrincipal}`,
    `user:${normPrincipal}`,
  ]);
  const hasKnownGroups = rawGroups !== undefined;
  const knownGroups = new Set<string>(
    (rawGroups ?? []).flatMap((g) => {
      const gl = g.trim().toLowerCase();
      const gn = normalizeGcpPrincipalToken(gl);
      return gl && gn && gl !== gn ? [gl, gn] : gl ? [gl] : [];
    })
  );

  const principalOrGroupMatches = (entry: string): boolean => {
    if (gcpPrincipalMatches(entry, principal)) return true;
    if (knownGroups.size === 0) return false;
    const low = entry.trim().toLowerCase();
    const core = normalizeGcpPrincipalToken(low);
    if (knownGroups.has(low) || (core && knownGroups.has(core))) return true;
    for (const g of knownGroups) {
      if (gcpPrincipalMatches(entry, g)) return true;
    }
    return false;
  };

  let unknownDecision: GcpGuardrailDecision | undefined;
  const recordUnknown = (policyName: string, reason: string, features: string[]) => {
    if (!unknownDecision) {
      unknownDecision = {
        verdict: 'UNKNOWN',
        guardrailKind: 'GCP_IAM_DENY',
        policyName,
        reason,
        unmodeledFeatures: [...new Set(features)],
      };
    } else {
      unknownDecision.unmodeledFeatures = [
        ...new Set([...(unknownDecision.unmodeledFeatures ?? []), ...features]),
      ];
    }
  };

  for (const policy of guardrails.gcpDenyPolicies) {
    if (policy.deniedPermissions.length === 0) continue;

    // 1. Permission & exceptionPermissions
    const permDenied = policy.deniedPermissions.some((dp) =>
      gcpPermissionMatches(dp, permission)
    );
    if (!permDenied) continue;

    if (
      policy.exceptionPermissions &&
      policy.exceptionPermissions.some((ep) => gcpPermissionMatches(ep, permission))
    ) {
      continue;
    }

    // 2. Resource hierarchy scope
    const scopeRes = evaluateGcpResourceScope(
      policy.targetResource,
      targetResource,
      guardrails.gcpResourceHierarchy
    );
    if (scopeRes === 'NO_MATCH') continue;

    // 3. Principal & exceptionPrincipals (+ group membership)
    const isDirectlyOrGroupExempt = policy.exceptionPrincipals.some((ep) =>
      principalOrGroupMatches(ep)
    );
    if (isDirectlyOrGroupExempt) continue;

    let principalState: 'MATCH' | 'NO_MATCH' | 'UNKNOWN' = 'NO_MATCH';
    const principalUnmodeled: string[] = [];

    const matchesDenied =
      policy.deniedPrincipals.length === 0 ||
      policy.deniedPrincipals.some((dp) => principalOrGroupMatches(dp));

    if (matchesDenied) {
      principalState = 'MATCH';
    } else if (
      !hasKnownGroups &&
      policy.deniedPrincipals.some((dp) => isGcpGroupOrWifPrincipalSet(dp))
    ) {
      principalState = 'UNKNOWN';
      principalUnmodeled.push('gcp-unresolved-denied-group');
    } else {
      continue;
    }

    // If exceptionPrincipals contains an unresolved group/WIF principalSet and principal's groups are unknown
    if (
      principalState === 'MATCH' &&
      !hasKnownGroups &&
      policy.exceptionPrincipals.some((ep) => isGcpGroupOrWifPrincipalSet(ep))
    ) {
      principalState = 'UNKNOWN';
      principalUnmodeled.push('gcp-unresolved-exception-group');
    }

    // 4. CEL denialCondition
    const celRes = evaluateGcpDenialCondition(
      policy.denialCondition,
      targetResource,
      guardrails.gcpResourceTags
    );
    if (celRes.state === 'FALSE') continue;

    const policyName = policy.displayName || policy.id;
    if (scopeRes === 'MATCH' && principalState === 'MATCH' && celRes.state === 'TRUE') {
      return {
        verdict: 'BLOCKED',
        guardrailKind: 'GCP_IAM_DENY',
        policyName,
        reason: `GCP IAM v2 Deny Policy "${policyName}" denies ${permission} on ${policy.targetResource}.`,
      };
    }

    const features = [...principalUnmodeled];
    if (scopeRes === 'UNKNOWN') features.push('gcp-resource-hierarchy-unknown');
    if (celRes.state === 'UNKNOWN') {
      features.push(celRes.unmodeled ?? 'gcp-cel-denialCondition');
    }
    recordUnknown(
      policyName,
      `GCP IAM v2 Deny Policy "${policyName}" may deny ${permission}, but evaluation is incomplete (${features.join(', ')}).`,
      features
    );
  }

  if (unknownDecision) {
    return unknownDecision;
  }

  return { verdict: 'ALLOWED' };
}

/**
 * Wrapper over `evaluateGcpDenyGuardrailV2`.
 * NEVER infers `targetResource` from the caller principal's service-account email
 * (a caller SA in project A may target resources in project B).
 * Preserves tri-state `decision: 'ALLOWED' | 'BLOCKED' | 'UNKNOWN'` and `unknown: true`
 * whenever target resource or condition scope cannot be resolved.
 */
export function evaluateGcpDenyGuardrail(
  permission: string,
  principal: string,
  guardrails: CloudGuardrailBundle,
  targetResource?: string
): {
  allowed: boolean;
  decision: 'ALLOWED' | 'BLOCKED' | 'UNKNOWN';
  unknown?: boolean;
  reason?: string;
  unmodeledFeatures?: string[];
  blockedBy?: { kind: 'GCP_IAM_DENY'; policyName: string };
} {
  const decision = evaluateGcpDenyGuardrailV2(
    permission,
    principal,
    guardrails,
    targetResource
  );
  if (decision.verdict === 'BLOCKED' && decision.policyName) {
    return {
      allowed: false,
      decision: 'BLOCKED',
      ...(decision.reason ? { reason: decision.reason } : {}),
      blockedBy: {
        kind: 'GCP_IAM_DENY',
        policyName: decision.policyName,
      },
    };
  }
  if (decision.verdict === 'UNKNOWN') {
    return {
      allowed: true,
      decision: 'UNKNOWN',
      unknown: true,
      ...(decision.reason ? { reason: decision.reason } : {}),
      ...(decision.unmodeledFeatures && decision.unmodeledFeatures.length > 0
        ? { unmodeledFeatures: decision.unmodeledFeatures }
        : {}),
    };
  }
  return { allowed: true, decision: 'ALLOWED' };
}

/**
 * Evaluates Conditional Access / Sign-On Policy enforcement for `user` on `appId`,
 * strictly separating phishing-resistant MFA enforcement, generic (phishable) MFA enforcement,
 * unmodeled conditional scope (`locations`, `platforms`, `clientAppTypes`, risk, OR grant controls,
 * or `excludeApplications` on wildcard baseline), provider/tenant boundaries, and unenforced states.
 *
 * Policies with `state !== 'enabled'` (`disabled` or `enabledForReportingButNotEnforced`),
 * policies belonging to a different IdP provider (`okta` vs `entra-id`), or policies from a
 * different tenant (when both `policy.tenantId` and `user.tenantId` are present without an
 * explicit observed bridge) NEVER grant protection.
 */
export function evaluateConditionalAccessEnforcement(
  user: IdpUserRecord,
  appId: string,
  policies: AzureConditionalAccessPolicy[],
  options?: { bridgedTenantIds?: ReadonlySet<string> }
): ConditionalAccessEnforcementResult {
  const userKeys = new Set<string>(
    [user.id, user.email].filter(Boolean).map((s) => s.trim().toLowerCase())
  );
  const groupKeys = new Set<string>(
    user.groupIds.filter(Boolean).map((g) => g.trim().toLowerCase())
  );
  const targetAppLow = appId.trim().toLowerCase();
  const isWildcardApp = targetAppLow === '*' || targetAppLow === '';

  const unconditionalPhishRes: string[] = [];
  const conditionalPhishRes: string[] = [];
  const unconditionalGenericMfa: string[] = [];
  const conditionalGenericMfa: string[] = [];
  const unmodeledPhishRes = new Set<string>();
  const unmodeledGeneric = new Set<string>();

  for (const policy of policies) {
    if (!policyMatchesUserScope(policy, user, options)) continue;
    if (policy.state !== 'enabled') continue;
    if (!policy.requiresMfa && !policy.requiresPhishingResistantMfa) continue;

    // 1. Check user & group exclusions
    const excludedByUser = policy.excludeUsers.some((eu) =>
      userKeys.has(eu.trim().toLowerCase())
    );
    if (excludedByUser) continue;

    const excludedByGroup = policy.excludeGroups.some((eg) =>
      groupKeys.has(eg.trim().toLowerCase())
    );
    if (excludedByGroup) continue;

    let excludeRoleUncertain = false;
    if (policy.excludeRoles && policy.excludeRoles.length > 0) {
      const excludesSuperAdmin = policy.excludeRoles.some((r) => {
        const low = r.trim().toLowerCase();
        return ENTRA_SUPER_ADMIN_ROLE_IDS.has(low) || /global\s+admin|super[_ -]?admin/i.test(low);
      });
      if (user.isSuperAdmin && excludesSuperAdmin) continue;
      excludeRoleUncertain = true;
    }

    // 2. Check user, group & directory role inclusions
    const includedByUser = policy.includeUsers.some((iu) => {
      const low = iu.trim().toLowerCase();
      return low === 'all' || low === '*' || userKeys.has(low);
    });
    const includedByGroup = policy.includeGroups.some((ig) => {
      const low = ig.trim().toLowerCase();
      return low === 'all' || low === '*' || groupKeys.has(low);
    });
    const includedByRole =
      Boolean(policy.includeRoles && policy.includeRoles.length > 0) &&
      user.isSuperAdmin &&
      policy.includeRoles!.some((r) => {
        const low = r.trim().toLowerCase();
        return ENTRA_SUPER_ADMIN_ROLE_IDS.has(low) || /global\s+admin|super[_ -]?admin/i.test(low);
      });

    if (!includedByUser && !includedByGroup && !includedByRole) continue;

    // 3. Check application exclusions & inclusions
    const excludeApps = policy.excludeApplications ?? [];
    if (!isWildcardApp && excludeApps.length > 0) {
      const excludedByApp = excludeApps.some((ea) => {
        const low = ea.trim().toLowerCase();
        return low === 'all' || low === '*' || low === targetAppLow;
      });
      if (excludedByApp) continue;
    }

    const appApplies =
      policy.includeApplications.length === 0 ||
      policy.includeApplications.some((ia) => {
        const low = ia.trim().toLowerCase();
        if (low === 'all' || low === '*') return true;
        return !isWildcardApp && low === targetAppLow;
      });
    if (!appApplies) continue;

    // 4. Detect conditional / unmodeled scope
    const policyUnmodeled = [...(policy.unmodeledConditions ?? [])];
    if (isWildcardApp && excludeApps.length > 0 && !policyUnmodeled.includes('excludeApplications')) {
      policyUnmodeled.push('excludeApplications');
    }
    if (excludeRoleUncertain && !policyUnmodeled.includes('excludeRoles')) {
      policyUnmodeled.push('excludeRoles');
    }

    const isConditional = Boolean(policy.hasConditionalScope || policyUnmodeled.length > 0);
    const name = policy.displayName || policy.id;

    if (policy.requiresPhishingResistantMfa) {
      if (isConditional) {
        conditionalPhishRes.push(name);
        if (policyUnmodeled.length === 0) unmodeledPhishRes.add('conditional-scope');
        for (const u of policyUnmodeled) unmodeledPhishRes.add(u);
      } else {
        unconditionalPhishRes.push(name);
      }
    } else if (policy.requiresMfa) {
      if (isConditional) {
        conditionalGenericMfa.push(name);
        if (policyUnmodeled.length === 0) unmodeledGeneric.add('conditional-scope');
        for (const u of policyUnmodeled) unmodeledGeneric.add(u);
      } else {
        unconditionalGenericMfa.push(name);
      }
    }
  }

  if (unconditionalPhishRes.length > 0) {
    return {
      status: 'ENFORCED_PHISHING_RESISTANT',
      matchedPolicyNames: unconditionalPhishRes,
      unmodeledConditions: [],
    };
  }
  if (conditionalPhishRes.length > 0) {
    return {
      status: 'UNKNOWN_CONDITIONAL_SCOPE',
      matchedPolicyNames: conditionalPhishRes,
      unmodeledConditions: [...unmodeledPhishRes],
    };
  }
  if (unconditionalGenericMfa.length > 0) {
    return {
      status: 'ENFORCED_GENERIC_MFA',
      matchedPolicyNames: unconditionalGenericMfa,
      unmodeledConditions: [],
    };
  }
  if (conditionalGenericMfa.length > 0) {
    return {
      status: 'UNKNOWN_CONDITIONAL_SCOPE',
      matchedPolicyNames: conditionalGenericMfa,
      unmodeledConditions: [...unmodeledGeneric],
    };
  }
  return {
    status: 'UNENFORCED',
    matchedPolicyNames: [],
    unmodeledConditions: [],
  };
}

/**
 * Evaluates whether an IdP user (and optional target application `appId`) is protected by
 * at least one **enabled** Conditional Access / Sign-On policy requiring MFA or
 * phishing-resistant FIDO2/WebAuthn MFA.
 *
 * Policies with `state !== 'enabled'` (`disabled` or `enabledForReportingButNotEnforced`),
 * policies with unmodeled conditional scope, and policies excluding the user, their groups,
 * or the target application NEVER grant unconditional protection.
 */
export function isUserProtectedByConditionalAccess(
  user: IdpUserRecord,
  appId: string,
  policies: AzureConditionalAccessPolicy[],
  options?: { bridgedTenantIds?: ReadonlySet<string> }
): {
  mfaRequired: boolean;
  phishingResistantRequired: boolean;
  policyName?: string;
} {
  const res = evaluateConditionalAccessEnforcement(user, appId, policies, options);
  if (res.status === 'ENFORCED_PHISHING_RESISTANT') {
    return {
      mfaRequired: true,
      phishingResistantRequired: true,
      ...(res.matchedPolicyNames[0] ? { policyName: res.matchedPolicyNames[0] } : {}),
    };
  }
  if (res.status === 'ENFORCED_GENERIC_MFA') {
    return {
      mfaRequired: true,
      phishingResistantRequired: false,
      ...(res.matchedPolicyNames[0] ? { policyName: res.matchedPolicyNames[0] } : {}),
    };
  }
  return {
    mfaRequired: false,
    phishingResistantRequired: false,
  };
}

// ============================================================================
// Sniffing & Parsing Helpers
// ============================================================================

function looksLikeGcpDenyRuleObject(rec: Record<string, unknown>): boolean {
  const rules = asArr(rec.rules);
  if (rules.some((r) => Boolean(asRec(asRec(r)?.denyRule)))) return true;
  if (Array.isArray(rec.deniedPermissions) && Array.isArray(rec.deniedPrincipals)) return true;
  return false;
}

function looksLikeAwsScpObject(rec: Record<string, unknown>): boolean {
  const kind = typeof rec.kind === 'string' ? rec.kind.toLowerCase() : '';
  if (kind === 'awsscppolicy' || kind === 'awsorganizationsscp') return true;
  if (String(rec.Type ?? '').toUpperCase() === 'SERVICE_CONTROL_POLICY') return true;

  const pol = asRec(rec.Policy);
  const polSum = asRec(pol?.PolicySummary);
  if (String(polSum?.Type ?? '').toUpperCase() === 'SERVICE_CONTROL_POLICY') return true;

  if (Array.isArray(rec.scps) && rec.scps.length > 0) return true;
  if (asRec(rec.awsOrgHierarchy) || asRec(rec.orgHierarchy)) return true;
  if (
    Array.isArray(rec.Policies) &&
    rec.Policies.some(
      (p) =>
        String(asRec(asRec(p)?.PolicySummary)?.Type ?? '').toUpperCase() ===
          'SERVICE_CONTROL_POLICY' ||
        String(asRec(p)?.Type ?? '').toUpperCase() === 'SERVICE_CONTROL_POLICY'
    )
  ) {
    return true;
  }
  if (
    (Array.isArray(rec.targetAccounts) || Array.isArray(rec.attachments)) &&
    (Boolean(rec.Statement) ||
      Boolean(rec.statements) ||
      Boolean(rec.policyDocument) ||
      Boolean(rec.Content))
  ) {
    return true;
  }
  return false;
}

function looksLikeAwsBoundaryObject(rec: Record<string, unknown>): boolean {
  const kind = typeof rec.kind === 'string' ? rec.kind.toLowerCase() : '';
  if (kind === 'awspermissionboundary') return true;
  if (Array.isArray(rec.permissionBoundaries) && rec.permissionBoundaries.length > 0) return true;

  if (
    (typeof rec.roleNameOrArn === 'string' ||
      typeof rec.roleArn === 'string' ||
      typeof rec.roleName === 'string') &&
    (Boolean(rec.policyDocument) ||
      Boolean(rec.PolicyDocument) ||
      Boolean(rec.statements) ||
      Boolean(rec.Statement))
  ) {
    return true;
  }

  if (Array.isArray(rec.RoleDetailList)) {
    return rec.RoleDetailList.some((r) => {
      const pb = asRec(asRec(r)?.PermissionsBoundary);
      return Boolean(pb && (pb.PermissionsBoundaryArn || pb.PolicyDocument));
    });
  }
  return false;
}

function looksLikeEntraObject(rec: Record<string, unknown>): boolean {
  const kind = typeof rec.kind === 'string' ? rec.kind.toLowerCase() : '';
  if (kind === 'entraidexport' || kind === 'azureentraexport' || kind === 'azureadexport') {
    return true;
  }
  const prov = typeof rec.provider === 'string' ? rec.provider.toLowerCase() : '';
  if (prov === 'entra-id' || prov === 'azure-ad' || prov === 'entra') return true;

  const odata = typeof rec['@odata.context'] === 'string' ? rec['@odata.context'] : '';
  if (odata.toLowerCase().includes('graph.microsoft.com')) return true;

  if (
    Array.isArray(rec.conditionalAccessPolicies) ||
    Array.isArray(rec.roleEligibilitySchedules) ||
    Array.isArray(rec.roleEligibilityScheduleInstances) ||
    Array.isArray(rec.directoryRoles) ||
    Array.isArray(rec.servicePrincipals)
  ) {
    return true;
  }

  if (
    Array.isArray(rec.users) &&
    rec.users.some((u) => {
      const ur = asRec(u);
      return Boolean(
        ur &&
          (typeof ur.userPrincipalName === 'string' ||
            typeof ur.accountEnabled === 'boolean' ||
            Array.isArray(ur.pimEligibleRoles) ||
            String(ur.provider ?? '').toLowerCase() === 'entra-id')
      );
    })
  ) {
    return true;
  }
  return false;
}

function looksLikeOktaObject(rec: Record<string, unknown>): boolean {
  const kind = typeof rec.kind === 'string' ? rec.kind.toLowerCase() : '';
  if (kind === 'oktaexport') return true;
  const prov = typeof rec.provider === 'string' ? rec.provider.toLowerCase() : '';
  if (prov === 'okta') return true;
  if (typeof rec.oktaDomain === 'string' || typeof rec.orgUrl === 'string') return true;

  // Reject SBOM / K8s / eBPF / Cloud IAM structures cleanly
  if (
    rec.bomFormat ||
    rec.spdxVersion ||
    rec.Results ||
    rec.matches ||
    rec.flow ||
    rec.process_exec ||
    rec.output_fields ||
    rec.RoleDetailList
  ) {
    return false;
  }
  if (typeof rec.apiVersion === 'string' && typeof rec.kind === 'string') {
    // Non-Okta K8s/CRD object
    return false;
  }

  const hasOktaContainer =
    Array.isArray(rec.users) ||
    Array.isArray(rec.groups) ||
    Array.isArray(rec.apps) ||
    Array.isArray(rec.applications);
  if (!hasOktaContainer) return false;

  const users = asArr(rec.users);
  if (
    users.some((u) => {
      const ur = asRec(u);
      const prof = asRec(ur?.profile);
      return Boolean(
        ur &&
          (typeof ur.email === 'string' ||
            typeof prof?.email === 'string' ||
            typeof prof?.login === 'string' ||
            typeof ur.mfaEnrolled === 'boolean' ||
            typeof ur.phishingResistantMfa === 'boolean')
      );
    })
  ) {
    return true;
  }

  const groups = asArr(rec.groups);
  if (
    groups.some((g) => {
      const gr = asRec(g);
      return Boolean(
        gr &&
          (gr.type === 'OKTA_GROUP' ||
            gr.type === 'APP_GROUP' ||
            Array.isArray(gr.memberUserIds) ||
            Array.isArray(gr.mappedCloudRoles) ||
            typeof gr.mappedK8sGroup === 'string' ||
            typeof gr.mappedGithubOrgAdmin === 'string')
      );
    })
  ) {
    return true;
  }

  const apps = [...asArr(rec.apps), ...asArr(rec.applications)];
  if (
    apps.some((a) => {
      const ar = asRec(a);
      return Boolean(
        ar &&
          (typeof ar.signOnMode === 'string' ||
            typeof ar.appKind === 'string' ||
            Array.isArray(ar.targetRoles))
      );
    })
  ) {
    return true;
  }

  return false;
}

function looksLikeAwsSsoPermissionSetEntry(rec: Record<string, unknown>): boolean {
  if (typeof rec.permissionSetName === 'string' && rec.permissionSetName.trim()) return true;
  if (typeof rec.PermissionSetArn === 'string' || typeof rec.permissionSetArn === 'string') return true;
  if (
    (typeof rec.Name === 'string' || typeof rec.name === 'string') &&
    (Array.isArray(rec.AccountAssignments) ||
      Array.isArray(rec.accountAssignments) ||
      Array.isArray(rec.ManagedPolicies) ||
      Array.isArray(rec.managedPolicyArns) ||
      Array.isArray(rec.ManagedPolicyArns))
  ) {
    return true;
  }
  return false;
}

function looksLikeAwsSsoPermissionSetsObject(
  rec: Record<string, unknown>,
  filename?: string
): boolean {
  const kindLow = typeof rec.kind === 'string' ? rec.kind.toLowerCase() : '';
  if (
    kindLow === 'awsidentitycenterpermissionsets' ||
    kindLow === 'awsssopermissionsets' ||
    kindLow === 'awsssopermissionsetbindings' ||
    kindLow === 'awsidentitycenter'
  ) {
    return true;
  }

  // Reject Terraform Plan JSON / State / SBOM / K8s manifests
  if (
    rec.planned_values ||
    rec.resource_changes ||
    rec.bomFormat ||
    rec.spdxVersion ||
    rec.RoleDetailList
  ) {
    return false;
  }

  if (Array.isArray(rec.PermissionSets) || Array.isArray(rec.permissionSets)) {
    return true;
  }
  if (Array.isArray(rec.awsSsoPermissionSets) || Array.isArray(rec.permissionSetBindings)) {
    return true;
  }
  if (
    Array.isArray(rec.AccountAssignments) &&
    rec.AccountAssignments.some((a) => {
      const ar = asRec(a);
      return Boolean(ar && (ar.PermissionSetArn || ar.permissionSetArn || ar.PermissionSetName));
    })
  ) {
    return true;
  }
  if (
    Array.isArray(rec.bindings) &&
    rec.bindings.some((b) => {
      const br = asRec(b);
      return Boolean(br && looksLikeAwsSsoPermissionSetEntry(br));
    })
  ) {
    return true;
  }
  if (looksLikeAwsSsoPermissionSetEntry(rec)) {
    return true;
  }
  if (
    filename &&
    /aws[-_]?sso[-_]?permission[-_]?sets/i.test(filename) &&
    (Array.isArray(rec.items) || Array.isArray(rec.bindings))
  ) {
    return true;
  }
  return false;
}

/**
 * Classifies an input payload as an Okta export, Microsoft Entra ID / Graph export,
 * AWS IAM Identity Center Permission Sets export, AWS Organizations SCP,
 * AWS IAM Permission Boundary, or GCP IAM v2 Deny Policy.
 * Returns `null` immediately for K8s YAML, Terraform, SBOM, CSV, or telemetry files.
 */
export function sniffIdpOrGuardrailInput(input: SourceInput): IdpOrGuardrailKind | null {
  const fn = input.filename.toLowerCase();
  if (
    fn.endsWith('.tf') ||
    fn.endsWith('.tfvars') ||
    fn.endsWith('.csv') ||
    fn.endsWith('.csv.gz') ||
    fn.endsWith('.ts') ||
    fn.endsWith('.js') ||
    fn.endsWith('.py') ||
    fn.endsWith('.go') ||
    fn.endsWith('.java')
  ) {
    return null;
  }

  const raw = input.content;
  const trimmed = (raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw).trim();
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) {
    return null;
  }

  const parsed = safeJsonParse(trimmed);
  if (!parsed) return null;

  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      const rec = asRec(item);
      if (!rec) continue;
      if (looksLikeAwsSsoPermissionSetsObject(rec, input.filename)) return 'aws-sso';
      if (looksLikeAwsScpObject(rec)) return 'aws-scp';
      if (looksLikeAwsBoundaryObject(rec)) return 'aws-boundary';
      if (looksLikeGcpDenyRuleObject(rec)) return 'gcp-deny';
      if (
        looksLikeEntraObject(rec) ||
        typeof rec.userPrincipalName === 'string' ||
        (asRec(rec.conditions) && asRec(rec.grantControls)) ||
        (typeof rec.roleDefinitionId === 'string' && typeof rec.principalId === 'string')
      ) {
        return 'entra-id';
      }
      const prof = asRec(rec.profile);
      if (
        looksLikeOktaObject(rec) ||
        (typeof rec.status === 'string' &&
          (typeof prof?.login === 'string' || typeof prof?.email === 'string')) ||
        rec.type === 'OKTA_GROUP' ||
        rec.type === 'APP_GROUP' ||
        typeof rec.signOnMode === 'string'
      ) {
        return 'okta';
      }
    }
    return null;
  }

  const rec = asRec(parsed);
  if (!rec) return null;

  // Check explicit `kind` discriminators first
  const kindLow = typeof rec.kind === 'string' ? rec.kind.toLowerCase() : '';
  if (kindLow === 'oktaexport') return 'okta';
  if (kindLow === 'entraidexport' || kindLow === 'azureentraexport' || kindLow === 'azureadexport') {
    return 'entra-id';
  }
  if (
    kindLow === 'awsidentitycenterpermissionsets' ||
    kindLow === 'awsssopermissionsets' ||
    kindLow === 'awsssopermissionsetbindings' ||
    kindLow === 'awsidentitycenter'
  ) {
    return 'aws-sso';
  }
  if (kindLow === 'awsscppolicy' || kindLow === 'awsorganizationsscp') return 'aws-scp';
  if (kindLow === 'awspermissionboundary') return 'aws-boundary';
  if (kindLow === 'gcpdenypolicy' || kindLow === 'gcpiamdenypolicy') return 'gcp-deny';

  if (looksLikeAwsScpObject(rec)) return 'aws-scp';
  if (looksLikeAwsBoundaryObject(rec)) return 'aws-boundary';
  if (
    looksLikeGcpDenyRuleObject(rec) ||
    (Array.isArray(rec.policies) &&
      rec.policies.some((p) => {
        const pr = asRec(p);
        return Boolean(pr && looksLikeGcpDenyRuleObject(pr));
      })) ||
    (Array.isArray(rec.denyPolicies) && rec.denyPolicies.length > 0)
  ) {
    return 'gcp-deny';
  }
  if (looksLikeEntraObject(rec)) return 'entra-id';
  if (looksLikeOktaObject(rec)) return 'okta';
  if (looksLikeAwsSsoPermissionSetsObject(rec, input.filename)) return 'aws-sso';

  return null;
}

// ============================================================================
// Normalization Helpers for Policies, IdP Users/Groups/Apps & Guardrails
// ============================================================================

function parseAwsStatements(rawDoc: unknown): AwsPolicyStatement[] {
  const parsed = typeof rawDoc === 'string' ? safeJsonParse(rawDoc) : rawDoc;
  if (!parsed) return [];

  let rawStatements: unknown[] = [];
  if (Array.isArray(parsed)) {
    rawStatements = parsed;
  } else {
    const rec = asRec(parsed);
    if (!rec) return [];
    const st = rec.Statement ?? rec.statements;
    if (Array.isArray(st)) {
      rawStatements = st;
    } else if (st && typeof st === 'object') {
      rawStatements = [st];
    } else if (rec.policyDocument || rec.PolicyDocument || rec.Content || rec.Document) {
      return parseAwsStatements(
        rec.policyDocument ?? rec.PolicyDocument ?? rec.Content ?? rec.Document
      );
    }
  }

  const out: AwsPolicyStatement[] = [];
  for (const item of rawStatements) {
    const st = asRec(item);
    if (!st) continue;
    const rawEff = String(st.Effect ?? st.effect ?? 'Allow').toLowerCase();
    const effect: 'Allow' | 'Deny' = rawEff === 'deny' ? 'Deny' : 'Allow';
    const actions = asStrArr(st.Action ?? st.action ?? st.actions);
    const notActions = asStrArr(st.NotAction ?? st.notAction ?? st.notActions);
    const resources = asStrArr(st.Resource ?? st.resource ?? st.resources);
    const notResources = asStrArr(st.NotResource ?? st.notResource ?? st.notResources);
    const rawCond = asRec(st.Condition ?? st.condition ?? st.conditions);
    let conditions: Record<string, Record<string, string | string[]>> | undefined;
    if (rawCond && Object.keys(rawCond).length > 0) {
      conditions = {};
      for (const [op, val] of Object.entries(rawCond)) {
        const inner = asRec(val);
        if (!inner) continue;
        conditions[op] = {};
        for (const [k, v] of Object.entries(inner)) {
          conditions[op][k] = Array.isArray(v) ? v.map(String) : String(v);
        }
      }
    }
    if (actions.length === 0 && notActions.length === 0) continue;
    out.push({
      effect,
      actions,
      ...(notActions.length > 0 ? { notActions } : {}),
      resources: resources.length > 0 ? resources : notResources.length > 0 ? [] : ['*'],
      ...(notResources.length > 0 ? { notResources } : {}),
      ...(conditions ? { conditions } : {}),
    });
  }
  return out;
}

function normalizeUserStatus(
  rawStatus: unknown,
  accountEnabled?: unknown
): IdpUserRecord['status'] {
  if (typeof rawStatus === 'string' && rawStatus.trim()) {
    const up = rawStatus.trim().toUpperCase();
    if (up === 'ACTIVE') return 'ACTIVE';
    if (up === 'SUSPENDED' || up === 'LOCKED_OUT' || up === 'DISABLED') return 'SUSPENDED';
    if (up === 'STAGED' || up === 'PROVISIONED') return 'STAGED';
    if (up === 'DEPROVISIONED' || up === 'DELETED') return 'DEPROVISIONED';
    return 'ACTIVE';
  }
  if (accountEnabled === false) return 'SUSPENDED';
  return 'ACTIVE';
}

function inferAppKind(raw: Record<string, unknown>): IdpAppMapping['appKind'] {
  const explicit = typeof raw.appKind === 'string' ? raw.appKind.trim().toLowerCase() : '';
  if (
    explicit === 'aws-sso' ||
    explicit === 'gcp-sso' ||
    explicit === 'azure-sso' ||
    explicit === 'github-org' ||
    explicit === 'k8s-oidc' ||
    explicit === 'other'
  ) {
    return explicit;
  }

  const label = `${String(raw.appName ?? '')} ${String(raw.label ?? '')} ${String(raw.name ?? '')} ${String(raw.displayName ?? '')}`.toLowerCase();
  if (raw.targetGithubOrg || raw.githubOrg || /\bgithub\b/.test(label)) return 'github-org';
  if (raw.targetK8sGroup || raw.k8sGroup || /\b(?:kubernetes|k8s|eks[-_ ]?oidc|gke[-_ ]?oidc|aks[-_ ]?oidc|dex)\b/.test(label)) {
    return 'k8s-oidc';
  }
  const targetRoles = asStrArr(raw.targetRoles ?? raw.cloudRoles ?? raw.roles);
  if (targetRoles.some((r) => r.includes('arn:aws:')) || /\b(?:amazon_aws|aws|iam[-_ ]?identity[-_ ]?center)\b/.test(label)) {
    return 'aws-sso';
  }
  if (targetRoles.some((r) => r.includes('gserviceaccount.com')) || /\b(?:gcp|google[-_ ]?cloud)\b/.test(label)) {
    return 'gcp-sso';
  }
  if (/\b(?:azure|entra|microsoft[-_ ]?azure)\b/.test(label)) {
    return 'azure-sso';
  }
  return 'other';
}

function evaluateOktaFactors(factors: unknown[]): {
  mfaEnrolled: boolean;
  phishingResistantMfa: boolean;
} {
  let mfaEnrolled = false;
  let phishingResistantMfa = false;
  for (const f of factors) {
    const fr = asRec(f);
    if (!fr) continue;
    const status = String(fr.status ?? 'ACTIVE').toUpperCase();
    if (status !== 'ACTIVE') continue;
    mfaEnrolled = true;
    const fType = String(fr.factorType ?? fr.type ?? '').toLowerCase();
    const prov = String(fr.provider ?? '').toUpperCase();
    const authName = String(asRec(fr.profile)?.authenticatorName ?? fr.name ?? '').toLowerCase();
    if (
      PHISHING_RESISTANT_OKTA_FACTORS.has(fType) ||
      prov === 'FIDO' ||
      /yubikey|fido2|webauthn|passkey|fastpass|smartcard|piv/.test(authName) ||
      fr.phishingResistant === true
    ) {
      phishingResistantMfa = true;
    }
  }
  return { mfaEnrolled, phishingResistantMfa };
}

function evaluateEntraAuthMethods(methods: unknown[]): {
  mfaEnrolled: boolean;
  phishingResistantMfa: boolean;
} {
  let mfaEnrolled = false;
  let phishingResistantMfa = false;
  for (const m of methods) {
    const rawStr =
      typeof m === 'string'
        ? m.toLowerCase()
        : `${String(asRec(m)?.['@odata.type'] ?? '')} ${String(asRec(m)?.type ?? '')} ${String(asRec(m)?.methodType ?? '')}`.toLowerCase();
    if (!rawStr.trim()) continue;
    if (ENTRA_MFA_METHODS.some((tok) => rawStr.includes(tok))) {
      mfaEnrolled = true;
    }
    if (PHISHING_RESISTANT_ENTRA_METHODS.some((tok) => rawStr.includes(tok))) {
      mfaEnrolled = true;
      phishingResistantMfa = true;
    }
  }
  return { mfaEnrolled, phishingResistantMfa };
}

function normalizeCaState(raw: unknown): AzureConditionalAccessPolicy['state'] {
  const s = String(raw ?? 'disabled').trim();
  const low = s.toLowerCase();
  if (low === 'enabled' || low === 'active') return 'enabled';
  if (low === 'enabledforreportingbutnotenforced' || low === 'report-only' || low === 'reportonly') {
    return 'enabledForReportingButNotEnforced';
  }
  return 'disabled';
}

function parseConditionalAccessPolicy(
  raw: Record<string, unknown>,
  sourceFile: string,
  index: number,
  defaultTenantId?: string,
  defaultProvider: IdpProvider = 'entra-id'
): AzureConditionalAccessPolicy {
  const cond = asRec(raw.conditions);
  const usersCond = asRec(cond?.users);
  const appsCond = asRec(cond?.applications);
  const grant = asRec(raw.grantControls);
  const strength = asRec(grant?.authenticationStrength);
  const builtIn = asStrArr(grant?.builtInControls).map((c) => c.toLowerCase());

  const strengthText = `${String(strength?.displayName ?? '')} ${String(strength?.id ?? '')}`.toLowerCase();
  const allowedCombs = asStrArr(strength?.allowedCombinations).map((c) => c.toLowerCase());
  const allCombsPhishingResistant =
    allowedCombs.length > 0 &&
    allowedCombs.every((c) =>
      /fido2|webauthn|passkey|windowshelloforbusiness|x509certificatemultifactor|certificatebasedauth/.test(
        c
      )
    );
  const anyCombPhishable =
    allowedCombs.length > 0 &&
    allowedCombs.some(
      (c) =>
        !/fido2|webauthn|passkey|windowshelloforbusiness|x509certificatemultifactor|certificatebasedauth/.test(
          c
        )
    );

  const explicitPhishingResistantStrength =
    strength?.id === ENTRA_PHISHING_RESISTANT_STRENGTH_ID ||
    /phishing[-_ ]?resistant|fido2|webauthn|passkey|certificate[-_ ]?based|\bcba\b/.test(
      strengthText
    );

  const requiresPhishingResistantMfa = Boolean(
    raw.requiresPhishingResistantMfa === true ||
      raw.phishingResistant === true ||
      allCombsPhishingResistant ||
      (explicitPhishingResistantStrength && !anyCombPhishable)
  );
  const strengthRequiresGenericMfa = Boolean(
    strength &&
      (allowedCombs.length > 0
        ? allowedCombs.every((c) => c !== 'password' && c !== 'federatedsinglefactor')
        : /mfa|multifactor|multi[-_ ]?factor|passwordless|phishing|fido2|webauthn|passkey|certificate|\bcba\b/.test(
            strengthText
          ))
  );
  const requiresMfa = Boolean(
    requiresPhishingResistantMfa ||
      raw.requiresMfa === true ||
      builtIn.includes('mfa') ||
      strengthRequiresGenericMfa
  );

  const includeUsers = asStrArr(raw.includeUsers ?? usersCond?.includeUsers);
  const excludeUsers = asStrArr(raw.excludeUsers ?? usersCond?.excludeUsers);
  const includeGroups = asStrArr(raw.includeGroups ?? usersCond?.includeGroups);
  const excludeGroups = asStrArr(raw.excludeGroups ?? usersCond?.excludeGroups);
  const includeRoles = asStrArr(raw.includeRoles ?? usersCond?.includeRoles);
  const excludeRoles = asStrArr(raw.excludeRoles ?? usersCond?.excludeRoles);
  const includeApplications = asStrArr(
    raw.includeApplications ?? appsCond?.includeApplications
  );
  const excludeApplications = asStrArr(
    raw.excludeApplications ?? appsCond?.excludeApplications
  );

  const rawOperator = String(raw.grantOperator ?? grant?.operator ?? '').trim().toUpperCase();
  const grantOperator: 'AND' | 'OR' | undefined =
    rawOperator === 'AND' ? 'AND' : rawOperator === 'OR' ? 'OR' : undefined;

  const unmodeledConditions: string[] = [...asStrArr(raw.unmodeledConditions)];
  const addUnmodeled = (tag: string) => {
    if (!unmodeledConditions.includes(tag)) unmodeledConditions.push(tag);
  };

  if (cond) {
    const loc = asRec(cond.locations);
    if (loc) {
      const incLoc = asStrArr(loc.includeLocations).map((s) => s.toLowerCase());
      const excLoc = asStrArr(loc.excludeLocations);
      if ((incLoc.length > 0 && !(incLoc.length === 1 && incLoc[0] === 'all')) || excLoc.length > 0) {
        addUnmodeled('locations');
      }
    }
    const plat = asRec(cond.platforms);
    if (plat) {
      const incPlat = asStrArr(plat.includePlatforms).map((s) => s.toLowerCase());
      const excPlat = asStrArr(plat.excludePlatforms);
      if (
        (incPlat.length > 0 && !(incPlat.length === 1 && incPlat[0] === 'all')) ||
        excPlat.length > 0
      ) {
        addUnmodeled('platforms');
      }
    }
    const clientAppTypes = asStrArr(cond.clientAppTypes).map((s) => s.toLowerCase());
    if (clientAppTypes.length > 0 && !clientAppTypes.includes('all')) {
      addUnmodeled('clientAppTypes');
    }
    if (asStrArr(cond.signInRiskLevels).length > 0) {
      addUnmodeled('signInRiskLevels');
    }
    if (asStrArr(cond.userRiskLevels).length > 0) {
      addUnmodeled('userRiskLevels');
    }
    const devices = asRec(cond.devices);
    if (devices && asRec(devices.deviceFilter)) {
      addUnmodeled('deviceFilter');
    }
  }

  const nonMfaBuiltIn = builtIn.filter((c) => c !== 'mfa');
  const effectiveOperator = grantOperator ?? (builtIn.length > 1 ? 'OR' : 'AND');
  if (
    effectiveOperator === 'OR' &&
    nonMfaBuiltIn.length > 0 &&
    (requiresMfa || requiresPhishingResistantMfa)
  ) {
    addUnmodeled('grantControls:OR-non-mfa');
  }

  const hasConditionalScope = Boolean(
    raw.hasConditionalScope === true || unmodeledConditions.length > 0
  );

  const id = String(raw.id ?? raw.displayName ?? raw.name ?? `ca-policy-${index + 1}`);
  const displayName = String(raw.displayName ?? raw.name ?? id);
  const rawProv = typeof raw.provider === 'string' ? raw.provider.trim().toLowerCase() : '';
  const policyProvider: IdpProvider =
    rawProv === 'okta' ? 'okta' : rawProv === 'entra-id' ? 'entra-id' : defaultProvider;
  const tenantId = extractTenantId(raw, policyProvider) ?? defaultTenantId;

  return {
    id,
    provider: policyProvider,
    ...(tenantId ? { tenantId } : {}),
    displayName,
    state: normalizeCaState(raw.state ?? raw.status ?? (raw.enabled === true ? 'enabled' : 'disabled')),
    includeUsers:
      includeUsers.length > 0 || includeGroups.length > 0 || includeRoles.length > 0
        ? includeUsers
        : ['All'],
    excludeUsers,
    includeGroups,
    excludeGroups,
    includeApplications: includeApplications.length > 0 ? includeApplications : ['All'],
    ...(excludeApplications.length > 0 ? { excludeApplications } : {}),
    ...(includeRoles.length > 0 ? { includeRoles } : {}),
    ...(excludeRoles.length > 0 ? { excludeRoles } : {}),
    ...(grantOperator ? { grantOperator } : {}),
    ...(hasConditionalScope ? { hasConditionalScope: true } : {}),
    ...(unmodeledConditions.length > 0 ? { unmodeledConditions } : {}),
    requiresMfa,
    requiresPhishingResistantMfa,
    sourceFile,
    sourceLine: typeof raw.sourceLine === 'number' ? raw.sourceLine : 1,
  };
}

function oktaConditionHasUnmodeledScope(cond: Record<string, unknown> | undefined): string[] {
  if (!cond) return [];
  const tags: string[] = [];
  const net = asRec(cond.network);
  if (net) {
    const conn = String(net.connection ?? '').toUpperCase();
    if (conn && conn !== 'ANYWHERE') tags.push('okta:network');
    if (asStrArr(net.include).length > 0 || asStrArr(net.exclude).length > 0) {
      if (!tags.includes('okta:network')) tags.push('okta:network');
    }
  }
  const plat = asRec(cond.platform);
  if (plat && (asArr(plat.include).length > 0 || asArr(plat.exclude).length > 0)) {
    tags.push('okta:platform');
  }
  const risk = asRec(cond.riskScore);
  if (risk && String(risk.level ?? '').toUpperCase() && String(risk.level).toUpperCase() !== 'ANY') {
    tags.push('okta:riskScore');
  }
  const dev = asRec(cond.device);
  if (dev && Object.keys(dev).length > 0) {
    tags.push('okta:device');
  }
  return tags;
}

function parseOktaPoliciesAsConditionalAccess(
  rawPolicies: unknown[],
  sourceFile: string,
  defaultTenantId?: string
): AzureConditionalAccessPolicy[] {
  const out: AzureConditionalAccessPolicy[] = [];
  for (let i = 0; i < rawPolicies.length; i++) {
    const p = asRec(rawPolicies[i]);
    if (!p) continue;
    const status = String(p.status ?? (p.enabled === true ? 'ACTIVE' : 'INACTIVE')).toUpperCase();
    const state: AzureConditionalAccessPolicy['state'] =
      status === 'ACTIVE' || status === 'ENABLED' ? 'enabled' : 'disabled';

    const cond = asRec(p.conditions);
    const people = asRec(cond?.people);
    const grpCond = asRec(people?.groups);
    const usrCond = asRec(people?.users);

    let requiresMfa = Boolean(p.requiresMfa === true || p.requireFactor === true);
    let requiresPhishingResistantMfa = Boolean(
      p.requiresPhishingResistantMfa === true || p.phishingResistant === true
    );
    const unmodeledConditions = oktaConditionHasUnmodeledScope(cond);

    const rawRules = asArr(p.rules);
    if (rawRules.length > 0) {
      const activeAllowRules: Array<{
        requiresMfa: boolean;
        requiresPhishRes: boolean;
        ruleCondTags: string[];
      }> = [];

      for (const rRaw of rawRules) {
        const rule = asRec(rRaw);
        if (!rule) continue;
        if (String(rule.status ?? 'ACTIVE').toUpperCase() !== 'ACTIVE') continue;

        const actions = asRec(rule.actions);
        const signon = asRec(actions?.signon ?? actions?.appSignOn);
        const access = String(signon?.access ?? 'ALLOW').toUpperCase();
        if (access === 'DENY') continue;

        let ruleRequiresMfa = Boolean(
          signon?.requireFactor === true ||
            String(signon?.factorMode ?? '').toUpperCase() === '2FA'
        );
        let ruleRequiresPhishRes = Boolean(
          rule.phishingResistant === true ||
            signon?.phishingResistant === true ||
            signon?.requiresPhishingResistantMfa === true
        );

        const verMethod = asRec(signon?.verificationMethod);
        if (verMethod) {
          const fMode = String(verMethod.factorMode ?? '').toUpperCase();
          if (fMode === '2FA') {
            ruleRequiresMfa = true;
          }
          const constraints = asArr(verMethod.constraints);
          if (constraints.length > 0) {
            const constraintResults = constraints.map((cRaw) => {
              const c = asRec(cRaw);
              if (!c) return { mfa: false, phishRes: false };
              const poss = asRec(c.possession);
              const know = asRec(c.knowledge);
              const cPhishRes = Boolean(
                c.phishingResistant === true ||
                  String(poss?.phishingResistant ?? '').toUpperCase() === 'REQUIRED' ||
                  String(poss?.hardwareProtected ?? '').toUpperCase() === 'REQUIRED'
              );
              const cMfa = Boolean(cPhishRes || fMode === '2FA' || (know && poss));
              return { mfa: cMfa, phishRes: cPhishRes };
            });
            // In Okta OIE, multiple constraints are OR-alternatives; ALL alternatives must enforce it
            if (constraintResults.every((r) => r.phishRes)) {
              ruleRequiresPhishRes = true;
              ruleRequiresMfa = true;
            }
            if (constraintResults.every((r) => r.mfa)) {
              ruleRequiresMfa = true;
            }
          }
        }

        const ruleCondTags = oktaConditionHasUnmodeledScope(asRec(rule.conditions));
        activeAllowRules.push({
          requiresMfa: ruleRequiresMfa || ruleRequiresPhishRes,
          requiresPhishRes: ruleRequiresPhishRes,
          ruleCondTags,
        });
      }

      if (activeAllowRules.length > 0) {
        // Universal quantification across ALL active ALLOW rules:
        // if ANY active ALLOW rule permits password-only or phishable auth, the policy does NOT enforce FIDO2/MFA!
        requiresPhishingResistantMfa = activeAllowRules.every((r) => r.requiresPhishRes);
        requiresMfa = activeAllowRules.every((r) => r.requiresMfa);

        // If every active ALLOW rule has narrow unmodeled conditions (no catch-all allow rule), mark conditional scope
        if (activeAllowRules.every((r) => r.ruleCondTags.length > 0)) {
          for (const r of activeAllowRules) {
            for (const tag of r.ruleCondTags) {
              if (!unmodeledConditions.includes(tag)) unmodeledConditions.push(tag);
            }
          }
        }
      }
    }

    const includeGroups = asStrArr(p.includeGroups ?? grpCond?.include);
    const excludeGroups = asStrArr(p.excludeGroups ?? grpCond?.exclude);
    const includeUsers = asStrArr(p.includeUsers ?? usrCond?.include);
    const excludeUsers = asStrArr(p.excludeUsers ?? usrCond?.exclude);
    const includeApps = asStrArr(p.includeApplications ?? p.appIds);
    const excludeApps = asStrArr(p.excludeApplications);
    const hasConditionalScope = unmodeledConditions.length > 0;

    const tenantId = extractTenantId(p, 'okta') ?? defaultTenantId;

    out.push({
      id: String(p.id ?? p.name ?? `okta-policy-${i + 1}`),
      provider: 'okta',
      ...(tenantId ? { tenantId } : {}),
      displayName: String(p.displayName ?? p.name ?? `okta-policy-${i + 1}`),
      state,
      includeUsers:
        includeUsers.length > 0
          ? includeUsers
          : includeGroups.some((g) => g.toLowerCase() === 'everyone') || includeGroups.length === 0
            ? ['All']
            : [],
      excludeUsers,
      includeGroups: includeGroups.filter((g) => g.toLowerCase() !== 'everyone'),
      excludeGroups,
      includeApplications: includeApps.length > 0 ? includeApps : ['All'],
      ...(excludeApps.length > 0 ? { excludeApplications: excludeApps } : {}),
      ...(hasConditionalScope ? { hasConditionalScope: true } : {}),
      ...(unmodeledConditions.length > 0 ? { unmodeledConditions } : {}),
      requiresMfa,
      requiresPhishingResistantMfa,
      sourceFile,
      sourceLine: typeof p.sourceLine === 'number' ? p.sourceLine : 1,
    });
  }
  return out;
}

function parseIdpPayload(
  provider: IdpProvider,
  parsed: unknown,
  sourceFile: string,
  idp: IdpBundle
): void {
  const tenantsCompatible = (a: string | undefined, b: string | undefined): boolean => {
    const na = normalizeIdpTenantId(a);
    const nb = normalizeIdpTenantId(b);
    return !na || !nb || na === nb;
  };

  // Normalize single-array payloads into structured container
  let container: Record<string, unknown>;
  if (Array.isArray(parsed)) {
    const users: unknown[] = [];
    const groups: unknown[] = [];
    const apps: unknown[] = [];
    const caPolicies: unknown[] = [];
    const pimSchedules: unknown[] = [];
    for (const item of parsed) {
      const rec = asRec(item);
      if (!rec) continue;
      if (asRec(rec.conditions) && asRec(rec.grantControls)) {
        caPolicies.push(rec);
      } else if (typeof rec.roleDefinitionId === 'string' && typeof rec.principalId === 'string') {
        pimSchedules.push(rec);
      } else if (
        rec.type === 'OKTA_GROUP' ||
        rec.type === 'APP_GROUP' ||
        Array.isArray(rec.memberUserIds) ||
        Array.isArray(rec.mappedCloudRoles)
      ) {
        groups.push(rec);
      } else if (
        typeof rec.signOnMode === 'string' ||
        typeof rec.appKind === 'string' ||
        Array.isArray(rec.targetRoles)
      ) {
        apps.push(rec);
      } else {
        users.push(rec);
      }
    }
    container = {
      users,
      groups,
      apps,
      conditionalAccessPolicies: caPolicies,
      roleEligibilitySchedules: pimSchedules,
    };
  } else {
    const rec = asRec(parsed);
    if (!rec) return;
    container = rec;
  }

  const containerTenantId = extractTenantId(container, provider);

  const userByIdOrEmail = new Map<string, IdpUserRecord>();
  const registerUser = (u: IdpUserRecord) => {
    userByIdOrEmail.set(u.id.toLowerCase(), u);
    if (u.email) userByIdOrEmail.set(u.email.toLowerCase(), u);
  };
  for (const existing of idp.users) {
    if (existing.provider === provider && tenantsCompatible(existing.tenantId, containerTenantId)) {
      registerUser(existing);
    }
  }

  const groupByIdOrName = new Map<string, IdpGroupRecord>();
  const registerGroup = (g: IdpGroupRecord) => {
    groupByIdOrName.set(g.id.toLowerCase(), g);
    if (g.name) groupByIdOrName.set(g.name.toLowerCase(), g);
  };
  for (const existing of idp.groups) {
    if (existing.provider === provider && tenantsCompatible(existing.tenantId, containerTenantId)) {
      registerGroup(existing);
    }
  }

  // Auxiliary lookup maps from raw Okta/Entra REST exports
  const rawFactorsMap = asRec(container.factors ?? container.userFactors) ?? {};
  const rawGroupMembersMap = asRec(container.groupMembers) ?? {};
  const rawAppGroupsMap = asRec(container.appGroups) ?? {};
  const rawAppUsersMap = asRec(container.appUsers) ?? {};
  const rawAdminRolesMap = asRec(container.adminRoles) ?? {};

  // Active static API tokens by userId / email (Okta /api/v1/api-tokens)
  const usersWithApiTokens = new Set<string>();
  for (const tokRaw of asArr(container.apiTokens)) {
    const tok = asRec(tokRaw);
    if (!tok) continue;
    const status = String(tok.status ?? 'ACTIVE').toUpperCase();
    if (status === 'REVOKED' || status === 'EXPIRED') continue;
    if (typeof tok.userId === 'string') usersWithApiTokens.add(tok.userId.toLowerCase());
    if (typeof tok.userEmail === 'string') usersWithApiTokens.add(tok.userEmail.toLowerCase());
  }

  // Entra directoryRoles -> super admin user IDs & roleDefinitionId -> displayName
  const superAdminPrincipalIds = new Set<string>();
  const directoryRoleNameById = new Map<string, string>();
  for (const drRaw of asArr(container.directoryRoles)) {
    const dr = asRec(drRaw);
    if (!dr) continue;
    const roleName = String(dr.displayName ?? dr.name ?? '');
    const roleId = String(dr.id ?? dr.roleTemplateId ?? '');
    if (roleId && roleName) directoryRoleNameById.set(roleId.toLowerCase(), roleName);
    if (dr.roleTemplateId && roleName) {
      directoryRoleNameById.set(String(dr.roleTemplateId).toLowerCase(), roleName);
    }

    const isGlobalAdminRole =
      ENTRA_SUPER_ADMIN_ROLE_IDS.has(String(dr.roleTemplateId ?? '').toLowerCase()) ||
      ENTRA_SUPER_ADMIN_ROLE_IDS.has(roleId.toLowerCase()) ||
      /global\s+administrator|privileged\s+role\s+administrator/i.test(roleName);

    if (isGlobalAdminRole) {
      for (const m of asArr(dr.members ?? dr.memberUserIds)) {
        const mid = typeof m === 'string' ? m : String(asRec(m)?.id ?? asRec(m)?.userPrincipalName ?? '');
        if (mid) superAdminPrincipalIds.add(mid.toLowerCase());
      }
    }
  }

  // 1. Parse Users
  for (const uRaw of asArr(container.users)) {
    const u = asRec(uRaw);
    if (!u) continue;
    const prof = asRec(u.profile);
    const email = String(
      u.email ?? u.userPrincipalName ?? u.mail ?? prof?.email ?? prof?.login ?? u.login ?? u.id ?? ''
    ).trim();
    const id = String(u.id ?? u.userId ?? u.objectId ?? email).trim();
    if (!id) continue;

    const firstLast = [prof?.firstName, prof?.lastName].filter(Boolean).map(String).join(' ').trim();
    const displayName = String(
      u.displayName ?? (firstLast || prof?.displayName || email || id)
    ).trim();

    const status = normalizeUserStatus(u.status, u.accountEnabled);

    // Evaluate MFA & Phishing-Resistant MFA
    const embeddedFactors = asArr(asRec(u._embedded)?.factors);
    const userFactors = [
      ...asArr(u.factors),
      ...embeddedFactors,
      ...asArr(rawFactorsMap[id]),
      ...asArr(rawFactorsMap[email]),
    ];
    const oktaFactorRes = evaluateOktaFactors(userFactors);
    const entraAuthRes = evaluateEntraAuthMethods(asArr(u.authenticationMethods));

    const phishingResistantMfa = Boolean(
      u.phishingResistantMfa === true ||
        u.isPhishingResistantMfaRegistered === true ||
        u.hasFido2 === true ||
        u.webauthnEnrolled === true ||
        oktaFactorRes.phishingResistantMfa ||
        entraAuthRes.phishingResistantMfa
    );
    const mfaEnrolled = Boolean(
      phishingResistantMfa ||
        u.mfaEnrolled === true ||
        u.isMfaRegistered === true ||
        oktaFactorRes.mfaEnrolled ||
        entraAuthRes.mfaEnrolled
    );

    // Super Admin detection
    const userRoleEntries = [
      ...asArr(u.roles),
      ...asArr(u.adminRoles),
      ...asArr(rawAdminRolesMap[id]),
      ...asArr(rawAdminRolesMap[email]),
    ].map((r) => (typeof r === 'string' ? r : String(asRec(r)?.type ?? asRec(r)?.label ?? asRec(r)?.name ?? '')));
    const isSuperAdmin = Boolean(
      u.isSuperAdmin === true ||
        u.isGlobalAdmin === true ||
        superAdminPrincipalIds.has(id.toLowerCase()) ||
        superAdminPrincipalIds.has(email.toLowerCase()) ||
        userRoleEntries.some((r) => /super[_ -]?admin|org[_ -]?admin|global[_ -]?admin/i.test(r))
    );

    // Static API Token detection
    const inlineActiveToken = asArr(u.apiTokens).some((t) => {
      const tr = asRec(t);
      const st = String(tr?.status ?? 'ACTIVE').toUpperCase();
      return st !== 'REVOKED' && st !== 'EXPIRED';
    });
    const hasStaticApiToken = Boolean(
      u.hasStaticApiToken === true ||
        u.hasClientSecret === true ||
        inlineActiveToken ||
        usersWithApiTokens.has(id.toLowerCase()) ||
        usersWithApiTokens.has(email.toLowerCase())
    );

    // Inline PIM eligible roles (Entra ID)
    const pimEligibleRoles: NonNullable<IdpUserRecord['pimEligibleRoles']> = [];
    for (const pRaw of asArr(u.pimEligibleRoles)) {
      const pr = asRec(pRaw);
      if (!pr) continue;
      const roleName = String(pr.roleName ?? pr.displayName ?? pr.roleDefinitionId ?? '').trim();
      if (!roleName) continue;
      pimEligibleRoles.push({
        roleName,
        scope: String(pr.scope ?? pr.directoryScopeId ?? '/'),
        requiresMfa: Boolean(pr.requiresMfa),
        requiresApproval: Boolean(pr.requiresApproval),
      });
    }

    const groupIds = [
      ...new Set([
        ...asStrArr(u.groupIds),
        ...asStrArr(u.groups),
        ...asArr(u.memberOf)
          .map((m) => (typeof m === 'string' ? m : String(asRec(m)?.id ?? asRec(m)?.displayName ?? '')))
          .filter(Boolean),
      ]),
    ];

    const userTenantId = extractTenantId(u, provider) ?? containerTenantId;

    const record: IdpUserRecord = {
      id,
      provider,
      ...(userTenantId ? { tenantId: userTenantId } : {}),
      email: email || id,
      displayName,
      status,
      mfaEnrolled,
      phishingResistantMfa,
      isSuperAdmin,
      groupIds,
      ...(pimEligibleRoles.length > 0 ? { pimEligibleRoles } : {}),
      ...(hasStaticApiToken ? { hasStaticApiToken: true } : {}),
      sourceFile,
      sourceLine: typeof u.sourceLine === 'number' ? u.sourceLine : 1,
    };

    const existingCandidate =
      userByIdOrEmail.get(id.toLowerCase()) ?? userByIdOrEmail.get(email.toLowerCase());
    const existing =
      existingCandidate && tenantsCompatible(existingCandidate.tenantId, record.tenantId)
        ? existingCandidate
        : undefined;
    if (existing) {
      if (!existing.tenantId && record.tenantId) existing.tenantId = record.tenantId;
      existing.mfaEnrolled = existing.mfaEnrolled || record.mfaEnrolled;
      existing.phishingResistantMfa = existing.phishingResistantMfa || record.phishingResistantMfa;
      existing.isSuperAdmin = existing.isSuperAdmin || record.isSuperAdmin;
      existing.hasStaticApiToken = Boolean(existing.hasStaticApiToken || record.hasStaticApiToken);
      for (const gid of record.groupIds) {
        if (!existing.groupIds.includes(gid)) existing.groupIds.push(gid);
      }
      if (record.pimEligibleRoles && record.pimEligibleRoles.length > 0) {
        existing.pimEligibleRoles = [...(existing.pimEligibleRoles ?? []), ...record.pimEligibleRoles];
      }
    } else {
      idp.users.push(record);
      registerUser(record);
    }
  }

  // 2. Attach top-level Entra PIM roleEligibilitySchedules / roleEligibilityScheduleInstances
  const rawPimSchedules = [
    ...asArr(container.roleEligibilitySchedules),
    ...asArr(container.roleEligibilityScheduleInstances),
  ];
  for (const sRaw of rawPimSchedules) {
    const s = asRec(sRaw);
    if (!s) continue;
    const principalKey = String(s.principalId ?? s.userId ?? s.principalEmail ?? '').trim();
    if (!principalKey) continue;
    const roleDef = asRec(s.roleDefinition);
    const roleDefId = String(s.roleDefinitionId ?? roleDef?.id ?? '').trim();
    const roleName = String(
      s.roleName ??
        roleDef?.displayName ??
        directoryRoleNameById.get(roleDefId.toLowerCase()) ??
        roleDefId
    ).trim();
    if (!roleName) continue;

    const rules = asRec(s.activationRules ?? s.policy);
    const requiresMfa = Boolean(s.requiresMfa ?? rules?.requiresMfa);
    const requiresApproval = Boolean(s.requiresApproval ?? rules?.requiresApproval);
    const scope = String(s.scope ?? s.directoryScopeId ?? '/');
    const pimTenantId = extractTenantId(s, provider) ?? containerTenantId;

    const candidateUser = userByIdOrEmail.get(principalKey.toLowerCase());
    let targetUser =
      candidateUser && tenantsCompatible(candidateUser.tenantId, pimTenantId)
        ? candidateUser
        : undefined;
    if (!targetUser) {
      targetUser = {
        id: principalKey,
        provider,
        ...(pimTenantId ? { tenantId: pimTenantId } : {}),
        email: String(s.principalEmail ?? principalKey),
        displayName: String(s.principalDisplayName ?? principalKey),
        status: 'ACTIVE',
        mfaEnrolled: false,
        phishingResistantMfa: false,
        isSuperAdmin: false,
        groupIds: [],
        pimEligibleRoles: [],
        sourceFile,
        sourceLine: typeof s.sourceLine === 'number' ? s.sourceLine : 1,
      };
      idp.users.push(targetUser);
      registerUser(targetUser);
    }
    targetUser.pimEligibleRoles = targetUser.pimEligibleRoles ?? [];
    targetUser.pimEligibleRoles.push({
      roleName,
      scope,
      requiresMfa,
      requiresApproval,
    });
  }

  // 3. Parse Groups
  for (const gRaw of asArr(container.groups)) {
    const g = asRec(gRaw);
    if (!g) continue;
    const prof = asRec(g.profile);
    const id = String(g.id ?? g.groupId ?? g.objectId ?? g.name ?? prof?.name ?? '').trim();
    if (!id) continue;
    const name = String(g.name ?? g.displayName ?? prof?.name ?? id).trim();

    const memberUserIds = [
      ...new Set([
        ...asStrArr(g.memberUserIds),
        ...asArr(g.members ?? g.users)
          .map((m) => (typeof m === 'string' ? m : String(asRec(m)?.id ?? asRec(m)?.email ?? '')))
          .filter(Boolean),
        ...asStrArr(rawGroupMembersMap[id]),
        ...asStrArr(rawGroupMembersMap[name]),
      ]),
    ];

    const mappedCloudRoles = [
      ...new Set([
        ...asStrArr(g.mappedCloudRoles),
        ...asStrArr(g.cloudRoles),
        ...asStrArr(g.awsRoles),
        ...asStrArr(prof?.mappedCloudRoles),
        ...asStrArr(prof?.awsRoleArn),
        ...asStrArr(prof?.cloudRoleArn),
      ]),
    ];
    const mappedK8sGroup =
      typeof g.mappedK8sGroup === 'string'
        ? g.mappedK8sGroup
        : typeof g.k8sGroup === 'string'
          ? g.k8sGroup
          : typeof g.oidcGroup === 'string'
            ? g.oidcGroup
            : typeof prof?.mappedK8sGroup === 'string'
              ? prof.mappedK8sGroup
              : undefined;
    const mappedGithubOrgAdmin =
      typeof g.mappedGithubOrgAdmin === 'string'
        ? g.mappedGithubOrgAdmin
        : typeof g.githubOrgAdmin === 'string'
          ? g.githubOrgAdmin
          : typeof prof?.mappedGithubOrgAdmin === 'string'
            ? prof.mappedGithubOrgAdmin
            : undefined;

    const groupTenantId = extractTenantId(g, provider) ?? containerTenantId;

    const record: IdpGroupRecord = {
      id,
      provider,
      ...(groupTenantId ? { tenantId: groupTenantId } : {}),
      name,
      memberUserIds,
      ...(mappedK8sGroup ? { mappedK8sGroup } : {}),
      ...(mappedCloudRoles.length > 0 ? { mappedCloudRoles } : {}),
      ...(mappedGithubOrgAdmin ? { mappedGithubOrgAdmin } : {}),
      sourceFile,
      sourceLine: typeof g.sourceLine === 'number' ? g.sourceLine : 1,
    };

    const existingGroupCandidate = groupByIdOrName.get(id.toLowerCase());
    const existing =
      existingGroupCandidate && tenantsCompatible(existingGroupCandidate.tenantId, record.tenantId)
        ? existingGroupCandidate
        : undefined;
    if (existing) {
      if (!existing.tenantId && record.tenantId) existing.tenantId = record.tenantId;
      for (const uid of record.memberUserIds) {
        if (!existing.memberUserIds.includes(uid)) existing.memberUserIds.push(uid);
      }
      if (record.mappedK8sGroup && !existing.mappedK8sGroup) {
        existing.mappedK8sGroup = record.mappedK8sGroup;
      }
      if (record.mappedGithubOrgAdmin && !existing.mappedGithubOrgAdmin) {
        existing.mappedGithubOrgAdmin = record.mappedGithubOrgAdmin;
      }
      if (record.mappedCloudRoles && record.mappedCloudRoles.length > 0) {
        existing.mappedCloudRoles = [
          ...new Set([...(existing.mappedCloudRoles ?? []), ...record.mappedCloudRoles]),
        ];
      }
    } else {
      idp.groups.push(record);
      registerGroup(record);
    }
  }

  // Bidirectional sync between user.groupIds and group.memberUserIds
  for (const g of idp.groups) {
    if (g.provider !== provider || !tenantsCompatible(g.tenantId, containerTenantId)) continue;
    for (const memberRef of g.memberUserIds) {
      const u = userByIdOrEmail.get(memberRef.toLowerCase());
      if (u && tenantsCompatible(g.tenantId, u.tenantId) && !u.groupIds.includes(g.id)) {
        u.groupIds.push(g.id);
      }
    }
  }
  for (const u of idp.users) {
    if (u.provider !== provider || !tenantsCompatible(u.tenantId, containerTenantId)) continue;
    for (const gid of u.groupIds) {
      const g = groupByIdOrName.get(gid.toLowerCase());
      if (g && tenantsCompatible(u.tenantId, g.tenantId) && !g.memberUserIds.includes(u.id)) {
        g.memberUserIds.push(u.id);
      }
    }
  }

  // 4. Parse SSO Apps & Entra Service Principals
  const rawApps = [
    ...asArr(container.apps),
    ...asArr(container.applications),
    ...asArr(container.servicePrincipals),
  ];
  for (const aRaw of rawApps) {
    const a = asRec(aRaw);
    if (!a) continue;
    const settingsApp = asRec(asRec(a.settings)?.app);
    const id = String(a.id ?? a.appId ?? a.name ?? a.label ?? a.displayName ?? '').trim();
    if (!id) continue;
    const appName = String(a.appName ?? a.label ?? a.displayName ?? a.name ?? id).trim();
    const appKind = inferAppKind(a);

    const assignedGroupIds = new Set<string>([
      ...asStrArr(a.assignedGroupIds),
      ...asStrArr(a.groupIds),
      ...asStrArr(a.groups),
      ...asStrArr(rawAppGroupsMap[id]),
      ...asStrArr(rawAppGroupsMap[appName]),
    ]);
    const assignedUserIds = new Set<string>([
      ...asStrArr(a.assignedUserIds),
      ...asStrArr(a.userIds),
      ...asStrArr(a.users),
      ...asStrArr(rawAppUsersMap[id]),
      ...asStrArr(rawAppUsersMap[appName]),
    ]);

    const targetRoles = new Set<string>([
      ...asStrArr(a.targetRoles),
      ...asStrArr(a.cloudRoles),
      ...asStrArr(a.roles),
      ...asStrArr(settingsApp?.targetRoles),
      ...asStrArr(settingsApp?.awsRoleArns),
      ...asStrArr(settingsApp?.roleArn),
    ]);

    // Support Entra appRoleAssignments & Okta _embedded assignments
    for (const assignRaw of [
      ...asArr(a.appRoleAssignments),
      ...asArr(a.assignments),
      ...asArr(asRec(a._embedded)?.group),
      ...asArr(asRec(a._embedded)?.user),
    ]) {
      const ar = asRec(assignRaw);
      if (!ar) continue;
      const pType = String(ar.principalType ?? '').toLowerCase();
      const pid = String(ar.principalId ?? ar.id ?? '').trim();
      if (pid) {
        if (pType === 'group') assignedGroupIds.add(pid);
        else if (pType === 'user') assignedUserIds.add(pid);
      }
      const aProf = asRec(ar.profile);
      for (const r of [...asStrArr(aProf?.samlRoles), ...asStrArr(aProf?.role)]) {
        // Okta AWS SAML role pairs can look like "arn:aws:iam::...:role/Admin,arn:aws:iam::...:saml-provider/Okta"
        const rolePart = r.split(',')[0].trim();
        if (rolePart) targetRoles.add(rolePart);
      }
    }

    const targetGithubOrg =
      typeof a.targetGithubOrg === 'string'
        ? a.targetGithubOrg
        : typeof a.githubOrg === 'string'
          ? a.githubOrg
          : typeof settingsApp?.githubOrg === 'string'
            ? settingsApp.githubOrg
            : undefined;
    const targetK8sGroup =
      typeof a.targetK8sGroup === 'string'
        ? a.targetK8sGroup
        : typeof a.k8sGroup === 'string'
          ? a.k8sGroup
          : typeof settingsApp?.k8sGroup === 'string'
            ? settingsApp.k8sGroup
            : undefined;

    const requiresPhishingResistantMfa = Boolean(
      a.requiresPhishingResistantMfa === true || a.phishingResistantMfaRequired === true
    );
    const requiresMfa = Boolean(
      requiresPhishingResistantMfa || a.requiresMfa === true || a.mfaRequired === true
    );

    const appTenantId = extractTenantId(a, provider) ?? containerTenantId;

    idp.apps.push({
      id,
      provider,
      ...(appTenantId ? { tenantId: appTenantId } : {}),
      appName,
      appKind,
      assignedGroupIds: [...assignedGroupIds],
      assignedUserIds: [...assignedUserIds],
      targetRoles: [...targetRoles],
      ...(targetGithubOrg ? { targetGithubOrg } : {}),
      ...(targetK8sGroup ? { targetK8sGroup } : {}),
      requiresMfa,
      requiresPhishingResistantMfa,
      sourceFile,
      sourceLine: typeof a.sourceLine === 'number' ? a.sourceLine : 1,
    });
  }

  // 5. Parse Conditional Access Policies (Entra) & Okta Sign-On Policies
  const rawCaPolicies = asArr(container.conditionalAccessPolicies);
  for (let i = 0; i < rawCaPolicies.length; i++) {
    const p = asRec(rawCaPolicies[i]);
    if (!p) continue;
    idp.conditionalAccessPolicies.push(
      parseConditionalAccessPolicy(p, sourceFile, i, containerTenantId, provider)
    );
  }

  if (provider === 'okta' && Array.isArray(container.policies)) {
    idp.conditionalAccessPolicies.push(
      ...parseOktaPoliciesAsConditionalAccess(container.policies, sourceFile, containerTenantId)
    );
  }

  // 6. Optional embedded AWS Identity Center Permission Sets inside an IdP export
  if (
    Array.isArray(container.awsSsoPermissionSets) ||
    Array.isArray(container.PermissionSets) ||
    Array.isArray(container.permissionSets)
  ) {
    const embeddedBindings = parseAwsSsoPermissionSets(container, sourceFile);
    mergeAwsSsoPermissionSets(idp, embeddedBindings);
  }
}

function extractManagedPolicyArnsFromRaw(rec: Record<string, unknown>): string[] {
  const arns = new Set<string>([
    ...asStrArr(rec.managedPolicyArns),
    ...asStrArr(rec.ManagedPolicyArns),
  ]);
  for (const raw of [...asArr(rec.managedPolicies), ...asArr(rec.ManagedPolicies)]) {
    if (typeof raw === 'string' && raw.trim()) {
      arns.add(raw.trim());
    } else {
      const pr = asRec(raw);
      const arn = String(pr?.Arn ?? pr?.arn ?? pr?.PolicyArn ?? pr?.policyArn ?? '').trim();
      if (arn) arns.add(arn);
    }
  }
  for (const raw of [
    ...asArr(rec.customerManagedPolicies),
    ...asArr(rec.CustomerManagedPolicyReferences),
    ...asArr(rec.customerManagedPolicyReferences),
  ]) {
    if (typeof raw === 'string' && raw.trim()) {
      arns.add(raw.trim());
    } else {
      const pr = asRec(raw);
      const arn = String(pr?.Arn ?? pr?.arn ?? '').trim();
      const name = String(pr?.Name ?? pr?.name ?? '').trim();
      if (arn) arns.add(arn);
      else if (name) arns.add(`arn:aws:iam::000000000000:policy/${name}`);
    }
  }
  return [...arns];
}

function extractInlineStatementsFromRaw(rec: Record<string, unknown>): AwsPolicyStatement[] {
  const out: AwsPolicyStatement[] = [];
  const candidates = [
    rec.inlinePolicyStatements,
    rec.InlinePolicyStatements,
    rec.inlinePolicy,
    rec.InlinePolicy,
    rec.inlinePolicyDocument,
    rec.InlinePolicyDocument,
  ];
  for (const c of candidates) {
    if (!c) continue;
    out.push(...parseAwsStatements(c));
  }
  for (const raw of [...asArr(rec.customerManagedPolicies), ...asArr(rec.CustomerManagedPolicies)]) {
    const pr = asRec(raw);
    const doc = pr?.Document ?? pr?.PolicyDocument ?? pr?.policyDocument;
    if (doc) out.push(...parseAwsStatements(doc));
  }
  return out;
}

/**
 * Merges `AwsSsoPermissionSetBinding[]` into `idp.awsSsoPermissionSets` with
 * deterministic deduplication and policy unioning per (permissionSetName, accountId, principal).
 */
export function mergeAwsSsoPermissionSets(
  idp: IdpBundle,
  bindings: AwsSsoPermissionSetBinding[]
): void {
  if (!bindings || bindings.length === 0) return;
  const existing = idp.awsSsoPermissionSets ?? [];
  const byKey = new Map<string, AwsSsoPermissionSetBinding>();

  const makeKey = (b: AwsSsoPermissionSetBinding) =>
    `${b.permissionSetName.trim().toLowerCase()}|${b.accountId.trim().toLowerCase()}|${b.principalType}|${b.principalIdOrName.trim().toLowerCase()}`;

  for (const item of existing) {
    byKey.set(makeKey(item), item);
  }

  for (const b of bindings) {
    if (!b.permissionSetName.trim() || !b.principalIdOrName.trim()) continue;
    const key = makeKey(b);
    const prev = byKey.get(key);
    if (prev) {
      if (!prev.permissionSetArn && b.permissionSetArn) {
        prev.permissionSetArn = b.permissionSetArn;
      }
      for (const arn of b.managedPolicyArns) {
        if (!prev.managedPolicyArns.includes(arn)) prev.managedPolicyArns.push(arn);
      }
      if (b.inlinePolicyStatements.length > 0) {
        const seenStmt = new Set(prev.inlinePolicyStatements.map((s) => JSON.stringify(s)));
        for (const st of b.inlinePolicyStatements) {
          const sig = JSON.stringify(st);
          if (!seenStmt.has(sig)) {
            seenStmt.add(sig);
            prev.inlinePolicyStatements.push(st);
          }
        }
      }
    } else {
      const clone: AwsSsoPermissionSetBinding = {
        permissionSetName: b.permissionSetName.trim(),
        ...(b.permissionSetArn ? { permissionSetArn: b.permissionSetArn.trim() } : {}),
        accountId: b.accountId.trim() || '000000000000',
        principalType: b.principalType === 'USER' ? 'USER' : 'GROUP',
        principalIdOrName: b.principalIdOrName.trim(),
        managedPolicyArns: [...new Set(b.managedPolicyArns.map((a) => a.trim()).filter(Boolean))],
        inlinePolicyStatements: [...b.inlinePolicyStatements],
        sourceFile: b.sourceFile,
        sourceLine: b.sourceLine,
      };
      existing.push(clone);
      byKey.set(key, clone);
    }
  }

  if (existing.length > 0) {
    idp.awsSsoPermissionSets = existing;
  }
}

/**
 * Parses `aws-sso-permission-sets.json` / `AWSIdentityCenterPermissionSets` / `PermissionSets`
 * JSON exports (from live AWS `sso-admin` collectors or offline exports) into canonical
 * `AwsSsoPermissionSetBinding[]`.
 */
export function parseAwsSsoPermissionSets(
  parsed: unknown,
  sourceFile = 'aws-sso-permission-sets.json'
): AwsSsoPermissionSetBinding[] {
  const out: AwsSsoPermissionSetBinding[] = [];

  // Optional IdentityStore lookup maps (GroupId -> DisplayName, UserId -> UserName/Email)
  const groupNameById = new Map<string, string>();
  const userNameById = new Map<string, string>();

  const rec = asRec(parsed);
  if (rec) {
    for (const gRaw of [
      ...asArr(rec.IdentityStoreGroups),
      ...asArr(rec.identityStoreGroups),
      ...asArr(rec.Groups),
    ]) {
      const g = asRec(gRaw);
      if (!g) continue;
      const gid = String(g.GroupId ?? g.groupId ?? g.id ?? '').trim();
      const dname = String(g.DisplayName ?? g.displayName ?? g.name ?? '').trim();
      if (gid && dname) groupNameById.set(gid.toLowerCase(), dname);
    }
    for (const uRaw of [
      ...asArr(rec.IdentityStoreUsers),
      ...asArr(rec.identityStoreUsers),
      ...asArr(rec.Users),
    ]) {
      const u = asRec(uRaw);
      if (!u) continue;
      const uid = String(u.UserId ?? u.userId ?? u.id ?? '').trim();
      const emails = asArr(u.Emails ?? u.emails);
      const firstEmail = String(asRec(emails[0])?.Value ?? asRec(emails[0])?.value ?? '').trim();
      const uname = String(firstEmail || u.UserName || u.userName || u.email || u.DisplayName || '').trim();
      if (uid && uname) userNameById.set(uid.toLowerCase(), uname);
    }
  }

  const resolvePrincipalLabel = (
    pType: 'GROUP' | 'USER',
    rawObj: Record<string, unknown>
  ): string => {
    const explicit = String(
      rawObj.principalIdOrName ??
        rawObj.PrincipalName ??
        rawObj.principalName ??
        rawObj.PrincipalDisplayName ??
        rawObj.principalDisplayName ??
        ''
    ).trim();
    if (explicit) return explicit;
    const rawId = String(rawObj.PrincipalId ?? rawObj.principalId ?? '').trim();
    if (!rawId) return '';
    return pType === 'GROUP'
      ? groupNameById.get(rawId.toLowerCase()) ?? rawId
      : userNameById.get(rawId.toLowerCase()) ?? rawId;
  };

  const pushDirectBinding = (item: Record<string, unknown>) => {
    const permArn = String(item.permissionSetArn ?? item.PermissionSetArn ?? item.arn ?? '').trim();
    const permName = String(
      item.permissionSetName ??
        item.PermissionSetName ??
        item.Name ??
        item.name ??
        (permArn ? extractAwsShortRoleName(permArn) : '')
    ).trim();
    if (!permName) return;

    const rawPType = String(item.principalType ?? item.PrincipalType ?? 'GROUP').toUpperCase();
    const principalType: 'GROUP' | 'USER' = rawPType === 'USER' ? 'USER' : 'GROUP';
    const principalIdOrName = resolvePrincipalLabel(principalType, item);
    if (!principalIdOrName) return;

    const accountId = String(
      item.accountId ?? item.AccountId ?? item.targetId ?? item.TargetId ?? '000000000000'
    ).trim();
    const managedPolicyArns = extractManagedPolicyArnsFromRaw(item);
    const inlinePolicyStatements = extractInlineStatementsFromRaw(item);
    const sourceLine = typeof item.sourceLine === 'number' ? item.sourceLine : 1;

    out.push({
      permissionSetName: permName,
      ...(permArn ? { permissionSetArn: permArn } : {}),
      accountId,
      principalType,
      principalIdOrName,
      managedPolicyArns,
      inlinePolicyStatements,
      sourceFile,
      sourceLine,
    });
  };

  // Index PermissionSet definitions so top-level AccountAssignments can join onto them
  interface PermSetMeta {
    name: string;
    arn?: string;
    managedPolicyArns: string[];
    inlinePolicyStatements: AwsPolicyStatement[];
    sourceLine: number;
  }
  const permSetByKey = new Map<string, PermSetMeta>();

  const processPermissionSetObj = (psRec: Record<string, unknown>) => {
    const permArn = String(
      psRec.PermissionSetArn ?? psRec.permissionSetArn ?? psRec.Arn ?? psRec.arn ?? ''
    ).trim();
    const permName = String(
      psRec.Name ??
        psRec.name ??
        psRec.PermissionSetName ??
        psRec.permissionSetName ??
        (permArn ? extractAwsShortRoleName(permArn) : '')
    ).trim();
    if (!permName) return;

    const managedPolicyArns = extractManagedPolicyArnsFromRaw(psRec);
    const inlinePolicyStatements = extractInlineStatementsFromRaw(psRec);
    const sourceLine = typeof psRec.sourceLine === 'number' ? psRec.sourceLine : 1;

    const meta: PermSetMeta = {
      name: permName,
      ...(permArn ? { arn: permArn } : {}),
      managedPolicyArns,
      inlinePolicyStatements,
      sourceLine,
    };
    permSetByKey.set(permName.toLowerCase(), meta);
    if (permArn) permSetByKey.set(permArn.toLowerCase(), meta);

    const assignments = [
      ...asArr(psRec.AccountAssignments),
      ...asArr(psRec.accountAssignments),
      ...asArr(psRec.Assignments),
      ...asArr(psRec.assignments),
    ];

    if (assignments.length > 0) {
      for (const aRaw of assignments) {
        const a = asRec(aRaw);
        if (!a) continue;
        const rawPType = String(a.PrincipalType ?? a.principalType ?? 'GROUP').toUpperCase();
        const principalType: 'GROUP' | 'USER' = rawPType === 'USER' ? 'USER' : 'GROUP';
        const principalIdOrName = resolvePrincipalLabel(principalType, a);
        if (!principalIdOrName) continue;
        const accountId = String(
          a.AccountId ??
            a.accountId ??
            a.TargetId ??
            a.targetId ??
            psRec.AccountId ??
            psRec.accountId ??
            '000000000000'
        ).trim();
        out.push({
          permissionSetName: permName,
          ...(permArn ? { permissionSetArn: permArn } : {}),
          accountId,
          principalType,
          principalIdOrName,
          managedPolicyArns: [...managedPolicyArns],
          inlinePolicyStatements: [...inlinePolicyStatements],
          sourceFile,
          sourceLine,
        });
      }
      return;
    }

    // Fallback: direct single-binding fields on the PermissionSet entry itself
    if (
      psRec.principalIdOrName ||
      psRec.PrincipalId ||
      psRec.principalId ||
      psRec.PrincipalName ||
      psRec.principalName
    ) {
      pushDirectBinding(psRec);
      return;
    }

    // Fallback: AccountIds + AssignedGroups / AssignedUsers arrays
    const accountIds = asStrArr(psRec.AccountIds ?? psRec.accountIds ?? psRec.AccountId ?? psRec.accountId);
    const assignedGroups = asStrArr(psRec.AssignedGroups ?? psRec.assignedGroups ?? psRec.groupIds);
    const assignedUsers = asStrArr(psRec.AssignedUsers ?? psRec.assignedUsers ?? psRec.userIds);
    const effAccounts = accountIds.length > 0 ? accountIds : ['000000000000'];
    for (const acct of effAccounts) {
      for (const grp of assignedGroups) {
        out.push({
          permissionSetName: permName,
          ...(permArn ? { permissionSetArn: permArn } : {}),
          accountId: acct,
          principalType: 'GROUP',
          principalIdOrName: groupNameById.get(grp.toLowerCase()) ?? grp,
          managedPolicyArns: [...managedPolicyArns],
          inlinePolicyStatements: [...inlinePolicyStatements],
          sourceFile,
          sourceLine,
        });
      }
      for (const usr of assignedUsers) {
        out.push({
          permissionSetName: permName,
          ...(permArn ? { permissionSetArn: permArn } : {}),
          accountId: acct,
          principalType: 'USER',
          principalIdOrName: userNameById.get(usr.toLowerCase()) ?? usr,
          managedPolicyArns: [...managedPolicyArns],
          inlinePolicyStatements: [...inlinePolicyStatements],
          sourceFile,
          sourceLine,
        });
      }
    }
  };

  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      const r = asRec(item);
      if (r) processPermissionSetObj(r);
    }
    return out;
  }

  if (!rec) return out;

  // Process nested PermissionSets / permissionSets / awsSsoPermissionSets / bindings / items
  for (const psRaw of [
    ...asArr(rec.PermissionSets),
    ...asArr(rec.permissionSets),
    ...asArr(rec.awsSsoPermissionSets),
    ...asArr(rec.permissionSetBindings),
    ...asArr(rec.bindings),
    ...asArr(rec.items),
  ]) {
    const psRec = asRec(psRaw);
    if (psRec) processPermissionSetObj(psRec);
  }

  // Process top-level AccountAssignments joined onto PermissionSets
  const topAssignments = [
    ...asArr(rec.AccountAssignments),
    ...asArr(rec.accountAssignments),
  ];
  for (const aRaw of topAssignments) {
    const a = asRec(aRaw);
    if (!a) continue;
    const psArn = String(a.PermissionSetArn ?? a.permissionSetArn ?? '').trim();
    const psNameRaw = String(a.PermissionSetName ?? a.permissionSetName ?? '').trim();
    const meta =
      (psArn ? permSetByKey.get(psArn.toLowerCase()) : undefined) ??
      (psNameRaw ? permSetByKey.get(psNameRaw.toLowerCase()) : undefined);
    const permName = meta?.name ?? psNameRaw ?? (psArn ? extractAwsShortRoleName(psArn) : '');
    if (!permName) continue;

    const rawPType = String(a.PrincipalType ?? a.principalType ?? 'GROUP').toUpperCase();
    const principalType: 'GROUP' | 'USER' = rawPType === 'USER' ? 'USER' : 'GROUP';
    const principalIdOrName = resolvePrincipalLabel(principalType, a);
    if (!principalIdOrName) continue;

    const accountId = String(
      a.AccountId ?? a.accountId ?? a.TargetId ?? a.targetId ?? '000000000000'
    ).trim();

    out.push({
      permissionSetName: permName,
      ...(meta?.arn || psArn ? { permissionSetArn: meta?.arn ?? psArn } : {}),
      accountId,
      principalType,
      principalIdOrName,
      managedPolicyArns: meta ? [...meta.managedPolicyArns] : extractManagedPolicyArnsFromRaw(a),
      inlinePolicyStatements: meta
        ? [...meta.inlinePolicyStatements]
        : extractInlineStatementsFromRaw(a),
      sourceFile,
      sourceLine: meta?.sourceLine ?? (typeof a.sourceLine === 'number' ? a.sourceLine : 1),
    });
  }

  // Single-object binding fallback
  if (out.length === 0 && looksLikeAwsSsoPermissionSetEntry(rec)) {
    processPermissionSetObj(rec);
  }

  return out;
}

function parseAwsScpAttachments(raw: unknown): AwsScpAttachment[] {
  const out: AwsScpAttachment[] = [];
  for (const item of asArr(raw)) {
    const r = asRec(item);
    if (!r) continue;
    const targetId = String(r.targetId ?? r.TargetId ?? r.id ?? r.Id ?? '').trim();
    if (!targetId) continue;
    const rawType = String(r.targetType ?? r.TargetType ?? r.type ?? r.Type ?? '')
      .trim()
      .toUpperCase();
    let targetType: AwsScpAttachment['targetType'];
    if (rawType === 'ROOT' || rawType === 'OU' || rawType === 'ACCOUNT') {
      targetType = rawType;
    } else if (rawType === 'ORGANIZATIONAL_UNIT') {
      targetType = 'OU';
    } else if (targetId.toLowerCase().startsWith('r-')) {
      targetType = 'ROOT';
    } else if (targetId.toLowerCase().startsWith('ou-')) {
      targetType = 'OU';
    } else {
      targetType = 'ACCOUNT';
    }
    out.push({ targetId, targetType });
  }
  return out;
}

function parseAwsOrgHierarchy(rec: Record<string, unknown>): AwsOrgHierarchy | undefined {
  const h =
    asRec(rec.awsOrgHierarchy) ??
    asRec(rec.orgHierarchy) ??
    asRec(rec.organizationHierarchy) ??
    (rec.accountPaths && typeof rec.rootId === 'string' ? rec : undefined);
  if (!h) return undefined;

  const rawPaths = asRec(h.accountPaths ?? h.AccountPaths);
  const accountPaths: Record<string, string[]> = {};
  if (rawPaths) {
    for (const [acct, chain] of Object.entries(rawPaths)) {
      const arr = asStrArr(chain);
      if (arr.length > 0) {
        accountPaths[acct.trim()] = arr;
      }
    }
  }
  const managementAccountId =
    typeof (h.managementAccountId ?? h.ManagementAccountId ?? h.masterAccountId ?? h.MasterAccountId) ===
    'string'
      ? String(
          h.managementAccountId ?? h.ManagementAccountId ?? h.masterAccountId ?? h.MasterAccountId
        ).trim()
      : undefined;
  const rootId = String(h.rootId ?? h.RootId ?? 'r-root').trim();
  const completeRaw = h.completeScpExport ?? h.CompleteScpExport;
  const completeScpExport = typeof completeRaw === 'boolean' ? completeRaw : undefined;

  if (Object.keys(accountPaths).length === 0 && !managementAccountId && !h.rootId && !h.RootId) {
    return undefined;
  }

  return {
    rootId,
    ...(managementAccountId ? { managementAccountId } : {}),
    accountPaths,
    ...(completeScpExport !== undefined ? { completeScpExport } : {}),
  };
}

function mergeAwsOrgHierarchy(
  guardrails: CloudGuardrailBundle,
  incoming: AwsOrgHierarchy | undefined
): void {
  if (!incoming) return;
  if (!guardrails.awsOrgHierarchy) {
    guardrails.awsOrgHierarchy = {
      rootId: incoming.rootId,
      ...(incoming.managementAccountId
        ? { managementAccountId: incoming.managementAccountId }
        : {}),
      accountPaths: { ...incoming.accountPaths },
      ...(incoming.completeScpExport !== undefined
        ? { completeScpExport: incoming.completeScpExport }
        : {}),
    };
    return;
  }
  const cur = guardrails.awsOrgHierarchy;
  if (!cur.rootId && incoming.rootId) cur.rootId = incoming.rootId;
  if (!cur.managementAccountId && incoming.managementAccountId) {
    cur.managementAccountId = incoming.managementAccountId;
  }
  for (const [k, v] of Object.entries(incoming.accountPaths)) {
    cur.accountPaths[k] = v;
  }
  if (incoming.completeScpExport !== undefined) {
    cur.completeScpExport = Boolean(cur.completeScpExport || incoming.completeScpExport);
  }
}

function parseAwsScpPayload(
  parsed: unknown,
  sourceFile: string,
  out: AwsScpPolicy[],
  guardrails?: CloudGuardrailBundle
): void {
  const pushOne = (rec: Record<string, unknown>, idx: number) => {
    const wrappedPol = asRec(rec.Policy);
    const summary = asRec(wrappedPol?.PolicySummary ?? rec.PolicySummary);
    const spec = asRec(rec.spec);
    const meta = asRec(rec.metadata);

    const id = String(
      rec.id ??
        rec.Id ??
        summary?.Id ??
        meta?.name ??
        rec.name ??
        rec.Name ??
        `scp-${idx + 1}`
    ).trim();
    const name = String(
      rec.name ??
        rec.Name ??
        summary?.Name ??
        meta?.name ??
        id
    ).trim();

    const attachments = parseAwsScpAttachments(
      rec.attachments ??
        rec.Attachments ??
        rec.targets ??
        rec.Targets ??
        wrappedPol?.attachments ??
        wrappedPol?.Attachments ??
        wrappedPol?.targets ??
        wrappedPol?.Targets ??
        spec?.attachments ??
        spec?.Attachments
    );

    const rawTargetAccounts = asStrArr(
      rec.targetAccounts ??
        rec.TargetAccounts ??
        wrappedPol?.targetAccounts ??
        wrappedPol?.TargetAccounts ??
        spec?.targetAccounts ??
        spec?.TargetAccounts
    );
    const targetAccounts =
      rawTargetAccounts.length > 0
        ? rawTargetAccounts
        : attachments.length > 0
          ? attachments.map((a) => a.targetId)
          : ['*'];

    const docCandidate =
      wrappedPol?.Content ??
      rec.Content ??
      rec.policyDocument ??
      rec.PolicyDocument ??
      spec?.policyDocument ??
      spec?.PolicyDocument ??
      spec?.statements ??
      rec.statements ??
      rec.Statement ??
      rec;

    const statements = parseAwsStatements(docCandidate);
    if (statements.length === 0) return;

    out.push({
      id,
      name,
      targetAccounts,
      ...(attachments.length > 0 ? { attachments } : {}),
      statements,
      sourceFile,
      sourceLine: typeof rec.sourceLine === 'number' ? rec.sourceLine : 1,
    });
  };

  if (Array.isArray(parsed)) {
    parsed.forEach((item, idx) => {
      const r = asRec(item);
      if (r) {
        if (guardrails) mergeAwsOrgHierarchy(guardrails, parseAwsOrgHierarchy(r));
        pushOne(r, idx);
      }
    });
    return;
  }

  const rec = asRec(parsed);
  if (!rec) return;

  if (guardrails) {
    mergeAwsOrgHierarchy(guardrails, parseAwsOrgHierarchy(rec));
  }

  if (Array.isArray(rec.scps)) {
    rec.scps.forEach((item, idx) => {
      const r = asRec(item);
      if (r) pushOne(r, idx);
    });
    return;
  }
  if (Array.isArray(rec.Policies)) {
    rec.Policies.forEach((item, idx) => {
      const r = asRec(item);
      if (r) pushOne(r, idx);
    });
    return;
  }

  pushOne(rec, 0);
}

function parseAwsBoundaryPayload(
  parsed: unknown,
  sourceFile: string,
  managedPolicyDocs: Map<string, AwsPolicyStatement[]>,
  out: AwsPermissionBoundary[]
): void {
  const pushStandalone = (rec: Record<string, unknown>) => {
    const spec = asRec(rec.spec);
    const meta = asRec(rec.metadata);
    const roleNameOrArn = String(
      rec.roleNameOrArn ??
        rec.roleArn ??
        rec.roleName ??
        spec?.roleNameOrArn ??
        spec?.roleArn ??
        spec?.roleName ??
        ''
    ).trim();
    if (!roleNameOrArn) return;

    const policyName = String(
      rec.policyName ??
        rec.name ??
        meta?.name ??
        spec?.policyName ??
        `boundary-${extractAwsShortRoleName(roleNameOrArn)}`
    ).trim();

    const docCandidate =
      rec.policyDocument ??
      rec.PolicyDocument ??
      rec.document ??
      spec?.policyDocument ??
      spec?.PolicyDocument ??
      rec.statements ??
      spec?.statements ??
      rec.Statement;

    let statements = parseAwsStatements(docCandidate);
    if (statements.length === 0 && typeof rec.policyArn === 'string') {
      statements = managedPolicyDocs.get(rec.policyArn.toLowerCase()) ?? [];
    }

    out.push({
      roleNameOrArn,
      policyName,
      statements,
      sourceFile,
      sourceLine: typeof rec.sourceLine === 'number' ? rec.sourceLine : 1,
    });
  };

  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      const r = asRec(item);
      if (r) pushStandalone(r);
    }
    return;
  }

  const rec = asRec(parsed);
  if (!rec) return;

  if (Array.isArray(rec.permissionBoundaries)) {
    for (const item of rec.permissionBoundaries) {
      const r = asRec(item);
      if (r) pushStandalone(r);
    }
    return;
  }

  if (Array.isArray(rec.RoleDetailList)) {
    for (const rRaw of rec.RoleDetailList) {
      const rr = asRec(rRaw);
      if (!rr) continue;
      const pb = asRec(rr.PermissionsBoundary);
      if (!pb) continue;
      const boundaryArn = String(pb.PermissionsBoundaryArn ?? '').trim();
      const inlineDoc = pb.PolicyDocument ?? pb.policyDocument;
      let statements = inlineDoc ? parseAwsStatements(inlineDoc) : [];
      if (statements.length === 0 && boundaryArn) {
        statements = managedPolicyDocs.get(boundaryArn.toLowerCase()) ?? [];
      }
      if (!boundaryArn && statements.length === 0) continue;

      const roleNameOrArn = String(rr.Arn ?? rr.RoleName ?? '').trim();
      if (!roleNameOrArn) continue;
      const policyName = boundaryArn
        ? extractAwsShortRoleName(boundaryArn)
        : `boundary-${extractAwsShortRoleName(roleNameOrArn)}`;

      out.push({
        roleNameOrArn,
        policyName,
        statements,
        sourceFile,
        sourceLine: 1,
      });
    }
    return;
  }

  pushStandalone(rec);
}

function parseGcpDenialCondition(raw: unknown): GcpDenialCondition | undefined {
  const c = asRec(raw);
  if (!c) return undefined;
  const expression = typeof c.expression === 'string' ? c.expression.trim() : '';
  if (!expression) return undefined;
  return {
    expression,
    ...(typeof c.title === 'string' && c.title.trim() ? { title: c.title.trim() } : {}),
    ...(typeof c.description === 'string' && c.description.trim()
      ? { description: c.description.trim() }
      : {}),
  };
}

function mergeGcpGuardrailContext(
  rec: Record<string, unknown>,
  guardrails?: CloudGuardrailBundle
): void {
  if (!guardrails) return;

  const rawHier = asRec(rec.gcpResourceHierarchy ?? rec.resourceHierarchy);
  if (rawHier) {
    guardrails.gcpResourceHierarchy = guardrails.gcpResourceHierarchy ?? {};
    for (const [resKey, chain] of Object.entries(rawHier)) {
      const arr = asStrArr(chain).map((s) => normalizeGcpResourcePath(s) || s);
      if (arr.length > 0) {
        const normKey = normalizeGcpResourcePath(resKey) || resKey.trim();
        guardrails.gcpResourceHierarchy[normKey] = arr;
      }
    }
  }

  const rawTags = asRec(rec.gcpResourceTags ?? rec.resourceTags);
  if (rawTags) {
    guardrails.gcpResourceTags = guardrails.gcpResourceTags ?? {};
    for (const [resKey, tagObj] of Object.entries(rawTags)) {
      const tr = asRec(tagObj);
      if (!tr) continue;
      const normKey = normalizeGcpResourcePath(resKey) || resKey.trim();
      const targetMap = guardrails.gcpResourceTags[normKey] ?? {};
      for (const [tk, tv] of Object.entries(tr)) {
        targetMap[tk] = String(tv);
      }
      guardrails.gcpResourceTags[normKey] = targetMap;
    }
  }

  const rawGroups = asRec(rec.gcpPrincipalGroups ?? rec.principalGroups);
  if (rawGroups) {
    guardrails.gcpPrincipalGroups = guardrails.gcpPrincipalGroups ?? {};
    for (const [principalKey, groups] of Object.entries(rawGroups)) {
      const arr = asStrArr(groups);
      if (arr.length > 0) {
        const existing = guardrails.gcpPrincipalGroups[principalKey.trim()] ?? [];
        guardrails.gcpPrincipalGroups[principalKey.trim()] = [...new Set([...existing, ...arr])];
      }
    }
  }
}

function extractGcpDenyTargetResource(
  rec: Record<string, unknown>,
  spec: Record<string, unknown> | undefined
): string {
  const explicit =
    typeof rec.targetResource === 'string'
      ? rec.targetResource.trim()
      : typeof spec?.targetResource === 'string'
        ? spec.targetResource.trim()
        : '';
  if (explicit) {
    return normalizeGcpResourcePath(explicit) || 'organizations/*';
  }
  const rawName = typeof rec.name === 'string' ? rec.name.trim() : '';
  if (rawName) {
    const decoded = decodeGcpResourceSegment(rawName);
    const m = /(?:^|\/)(organizations|folders|projects)\/([^/?#\s]+)/i.exec(decoded);
    if (m) {
      return `${m[1].toLowerCase()}/${m[2].toLowerCase()}`;
    }
  }
  return 'organizations/*';
}

function parseGcpDenyPayload(
  parsed: unknown,
  sourceFile: string,
  out: GcpDenyPolicy[],
  guardrails?: CloudGuardrailBundle
): void {
  const pushPolicyObj = (rec: Record<string, unknown>, idx: number) => {
    const spec = asRec(rec.spec);
    const meta = asRec(rec.metadata);
    const baseId = String(
      rec.id ?? rec.uid ?? rec.name ?? meta?.name ?? `gcp-deny-${idx + 1}`
    ).trim();
    const displayName = String(
      rec.displayName ?? meta?.name ?? rec.name ?? baseId
    ).trim();
    const targetResource = extractGcpDenyTargetResource(rec, spec);

    const rules = asArr(rec.rules ?? spec?.rules);
    if (rules.length > 0) {
      let ruleIdx = 0;
      for (const rRaw of rules) {
        const rr = asRec(rRaw);
        const dr = asRec(rr?.denyRule ?? rr);
        if (!dr) continue;
        const deniedPermissions = asStrArr(dr.deniedPermissions);
        if (deniedPermissions.length === 0) continue;
        const deniedPrincipals = asStrArr(dr.deniedPrincipals);
        const exceptionPrincipals = asStrArr(dr.exceptionPrincipals);
        const exceptionPermissions = asStrArr(dr.exceptionPermissions);
        const denialCondition = parseGcpDenialCondition(
          dr.denialCondition ?? rr?.denialCondition
        );
        out.push({
          id: rules.length > 1 ? `${baseId}#rule-${ruleIdx + 1}` : baseId,
          displayName:
            typeof rr?.description === 'string' && rules.length > 1
              ? `${displayName} (${rr.description})`
              : displayName,
          targetResource,
          deniedPrincipals:
            deniedPrincipals.length > 0 ? deniedPrincipals : ['principalSet://goog/public:all'],
          exceptionPrincipals,
          deniedPermissions,
          ...(exceptionPermissions.length > 0 ? { exceptionPermissions } : {}),
          ...(denialCondition ? { denialCondition } : {}),
          sourceFile,
          sourceLine: typeof rec.sourceLine === 'number' ? rec.sourceLine : 1,
        });
        ruleIdx++;
      }
      return;
    }

    const deniedPermissions = asStrArr(rec.deniedPermissions ?? spec?.deniedPermissions);
    if (deniedPermissions.length === 0) return;
    const deniedPrincipals = asStrArr(rec.deniedPrincipals ?? spec?.deniedPrincipals);
    const exceptionPrincipals = asStrArr(rec.exceptionPrincipals ?? spec?.exceptionPrincipals);
    const exceptionPermissions = asStrArr(
      rec.exceptionPermissions ?? spec?.exceptionPermissions
    );
    const denialCondition = parseGcpDenialCondition(
      rec.denialCondition ?? spec?.denialCondition
    );

    out.push({
      id: baseId,
      displayName,
      targetResource,
      deniedPrincipals:
        deniedPrincipals.length > 0 ? deniedPrincipals : ['principalSet://goog/public:all'],
      exceptionPrincipals,
      deniedPermissions,
      ...(exceptionPermissions.length > 0 ? { exceptionPermissions } : {}),
      ...(denialCondition ? { denialCondition } : {}),
      sourceFile,
      sourceLine: typeof rec.sourceLine === 'number' ? rec.sourceLine : 1,
    });
  };

  if (Array.isArray(parsed)) {
    parsed.forEach((item, idx) => {
      const r = asRec(item);
      if (r) {
        mergeGcpGuardrailContext(r, guardrails);
        pushPolicyObj(r, idx);
      }
    });
    return;
  }

  const rec = asRec(parsed);
  if (!rec) return;
  mergeGcpGuardrailContext(rec, guardrails);

  if (Array.isArray(rec.policies)) {
    rec.policies.forEach((item, idx) => {
      const r = asRec(item);
      if (r) pushPolicyObj(r, idx);
    });
    return;
  }
  if (Array.isArray(rec.denyPolicies)) {
    rec.denyPolicies.forEach((item, idx) => {
      const r = asRec(item);
      if (r) pushPolicyObj(r, idx);
    });
    return;
  }

  pushPolicyObj(rec, 0);
}

/**
 * Parses all Enterprise IdP (Okta, Microsoft Entra ID / Graph, AWS IAM Identity Center)
 * and Cloud Policy Guardrail (AWS Organizations SCP, AWS IAM Permission Boundaries,
 * GCP IAM v2 Deny Policies) inputs from a mixed set of `SourceInput` files in pure TypeScript
 * (zero `node:*` imports).
 */
export function parseIdpAndGuardrails(
  inputs: SourceInput[],
  extraAwsSsoPermissionSets?: AwsSsoPermissionSetBinding[]
): {
  idp: IdpBundle;
  guardrails: CloudGuardrailBundle;
} {
  const idp: IdpBundle = {
    users: [],
    groups: [],
    apps: [],
    conditionalAccessPolicies: [],
  };
  const guardrails: CloudGuardrailBundle = {
    awsScps: [],
    awsPermissionBoundaries: [],
    gcpDenyPolicies: [],
  };

  // Pre-pass: index AWS managed Policy documents across inputs so RoleDetailList PermissionsBoundaryArn resolves cleanly
  const managedPolicyDocs = new Map<string, AwsPolicyStatement[]>();
  const classified: Array<{
    kind: IdpOrGuardrailKind;
    input: SourceInput;
    parsed: unknown;
  }> = [];

  for (const input of inputs) {
    const kind = sniffIdpOrGuardrailInput(input);
    if (!kind) continue;
    const parsed = safeJsonParse(input.content);
    if (!parsed) continue;
    classified.push({ kind, input, parsed });

    const rec = asRec(parsed);
    if (rec && Array.isArray(rec.Policies)) {
      for (const pRaw of rec.Policies) {
        const pr = asRec(pRaw);
        if (!pr?.Arn) continue;
        const versions = asArr(pr.PolicyVersionList);
        const defaultVer =
          versions.find((v) => asRec(v)?.IsDefaultVersion === true) ?? versions[0];
        const doc = asRec(defaultVer)?.Document ?? pr.Document ?? pr.PolicyDocument;
        if (doc) {
          managedPolicyDocs.set(String(pr.Arn).toLowerCase(), parseAwsStatements(doc));
        }
      }
    }
  }

  for (const { kind, input, parsed } of classified) {
    switch (kind) {
      case 'okta':
        parseIdpPayload('okta', parsed, input.filename, idp);
        break;
      case 'entra-id':
        parseIdpPayload('entra-id', parsed, input.filename, idp);
        break;
      case 'aws-sso':
        mergeAwsSsoPermissionSets(idp, parseAwsSsoPermissionSets(parsed, input.filename));
        break;
      case 'aws-scp':
        parseAwsScpPayload(parsed, input.filename, guardrails.awsScps, guardrails);
        break;
      case 'aws-boundary':
        parseAwsBoundaryPayload(
          parsed,
          input.filename,
          managedPolicyDocs,
          guardrails.awsPermissionBoundaries
        );
        break;
      case 'gcp-deny':
        parseGcpDenyPayload(parsed, input.filename, guardrails.gcpDenyPolicies, guardrails);
        break;
    }
  }

  if (extraAwsSsoPermissionSets && extraAwsSsoPermissionSets.length > 0) {
    mergeAwsSsoPermissionSets(idp, extraAwsSsoPermissionSets);
  }

  return { idp, guardrails };
}
