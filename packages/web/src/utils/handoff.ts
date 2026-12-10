/**
 * Hands the visitor's files (or a chosen sample) from the landing page to the
 * workbench. Kept in sessionStorage, so it never leaves this browser tab.
 */
export interface Handoff {
  name: string;
  inputs?: Array<{ filename: string; content: string }>;
  preset?: string;
}

const KEY = 'shear-handoff';

export function writeHandoff(h: Handoff): boolean {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(h));
    return true;
  } catch {
    return false;
  }
}

/** Reads the handoff once and clears it, so a reload falls back to the default sample. */
export function takeHandoff(): Handoff | null {
  try {
    const raw = sessionStorage.getItem(KEY);
    if (!raw) return null;
    sessionStorage.removeItem(KEY);
    const h = JSON.parse(raw) as Handoff;
    return h && (h.preset || h.inputs?.length) ? h : null;
  } catch {
    return null;
  }
}
