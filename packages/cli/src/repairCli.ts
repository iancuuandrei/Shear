// Only this private entry is bundled. TypeScript development builds use these
// same imports directly, as do the other CLI consumers of rbacRepair.ts.
export { readRbacFile, runRbacRepair, verifyRbacRepair } from './rbacRepair.js';
export {
  compareRbacChangeFromStrings,
  reviewRbacRepairFromStrings,
  verifyRbacReviewFromStrings,
} from '@shear/core/repair';
