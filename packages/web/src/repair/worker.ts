import {
  createRbacReviewSession, verifyRbacRepairFromStrings, verifyRbacReviewFromStrings,
  type RbacChangeReview, type RbacReview, type RepairBundle,
} from '@shear/core';

type Request = { contract: string } & (
  { action: 'review' } |
  { action: 'compare'; candidate: string } |
  { action: 'verify'; receipt: string | RepairBundle; candidate?: string }
);
export type Job = { source: string } & Request;
export type Command = { action: 'clear' } | ({ id: number; source?: string } & Request);
export type Reply = { report: RbacReview } | { comparison: RbacChangeReview } | { verified: string } | { error: string };
export type Response = { id: number; reply: Reply };

// One screen owns this worker. Only the current source can be omitted from
// subsequent messages. Verification always rebuilds from the actual strings.
const session = createRbacReviewSession();
let activeSource: string | undefined;

function handle(job: Job): Reply {
  const { source, contract } = job;
  if (job.action === 'compare') {
    return { comparison: session.compare(source, contract, job.candidate) };
  }
  if (job.action === 'review') {
    return { report: session.review(source, contract) };
  }
  const input = typeof job.receipt === 'string' ? JSON.parse(job.receipt) : job.receipt;
  const review = input?.format === 'shear-rbac-review-v1';
  const verdict = review ? verifyRbacReviewFromStrings(source, contract, input)
    : verifyRbacRepairFromStrings(source, contract, input);
  if (!verdict.valid) return { error: verdict.errors.join(' · ') };
  const b: RepairBundle = review ? input.bundle : input;
  if (job.candidate !== undefined && job.candidate !== b.patchedSource)
    return { error: 'Candidate bytes differ from the receipt.' };
  const meaning = b.plan.status === 'optimal' ? 'Minimum cost verified.'
    : b.plan.status === 'infeasible' ? 'Infeasibility verified. There is no candidate.'
    : 'Search stopped early. Optimality is unproven.';
  const compared = job.candidate !== undefined ? ' Candidate bytes match.' : '';
  return { verified: 'Replay passed. ' + meaning + compared + (review ? ' Choices recomputed.' : '') };
}

self.onmessage = ({ data }: MessageEvent<Command>) => {
  if (data.action === 'clear' || data.source !== undefined) {
    session.clear();
    activeSource = undefined;
    if (data.action === 'clear') return;
    activeSource = data.source;
  }
  let reply: Reply;
  try {
    if (activeSource === undefined) throw new Error('Review requires a manifest.');
    reply = handle({ ...data, source: activeSource });
  } catch (e) {
    reply = { error: e instanceof Error ? e.message : String(e) };
  }
  self.postMessage({ id: data.id, reply } satisfies Response);
};
