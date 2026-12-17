import { readFileSync } from 'node:fs';
import { runRbacRepairFromStrings, verifyRbacRepairFromStrings, type RepairBundle } from '@shear/core/repair';

export {
  runRbacRepairFromStrings,
  verifyRbacRepairFromStrings,
  resolveSelectedRbacEdits,
  type RepairBundle,
  type ResolvedRbacEdit,
  type RbacRepairScope,
} from '@shear/core/repair';

export const readRbacFile = (file: string) =>
  new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(readFileSync(file));

export function runRbacRepair(
  sourceFile: string,
  contractFile: string,
  options: { timeBudgetMs?: number } = {}
): RepairBundle {
  return runRbacRepairFromStrings(readRbacFile(sourceFile), readRbacFile(contractFile), options);
}

export function verifyRbacRepair(
  sourceFile: string,
  contractFile: string,
  bundle: unknown
): { valid: boolean; errors: string[] } {
  try {
    return verifyRbacRepairFromStrings(readRbacFile(sourceFile), readRbacFile(contractFile), bundle);
  } catch (error) {
    return { valid: false, errors: [error instanceof Error ? error.message : String(error)] };
  }
}
