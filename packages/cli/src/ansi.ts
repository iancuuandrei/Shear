import type { RiskGrade, Severity } from '@kubecut/core';

export function shouldUseColor(noColorFlag = false): boolean {
  if (noColorFlag) return false;
  if ('NO_COLOR' in process.env) return false;
  if (process.env.TERM === 'dumb') return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return Boolean(process.stdout.isTTY);
}

export function createColors(enabled: boolean) {
  const wrap = (code: string) => (text: string) => (enabled ? `\x1b[${code}m${text}\x1b[0m` : text);
  const bold = wrap('1');
  const dim = wrap('2');
  const red = wrap('31');
  const green = wrap('32');
  const yellow = wrap('33');
  const cyan = wrap('36');
  const gray = wrap('90');

  return {
    bold,
    dim,
    red,
    green,
    yellow,
    cyan,
    gray,
    severity(sev: Severity | 'TOXIC'): string {
      if (sev === 'TOXIC') return bold(yellow('TOXIC'));
      if (sev === 'CRITICAL') return bold(red('CRITICAL'));
      if (sev === 'HIGH') return yellow('HIGH');
      if (sev === 'MEDIUM') return cyan('MEDIUM');
      return gray('LOW');
    },
    gradeBadge(grade: RiskGrade): string {
      if (grade === 'A') return bold(green('[A]'));
      if (grade === 'B') return bold(cyan('[B]'));
      if (grade === 'C') return bold(yellow('[C]'));
      if (grade === 'D') return bold(yellow('[D]'));
      return bold(red('[F]'));
    },
    exposureBar(pct: number, width = 20): string {
      const clamped = Math.max(0, Math.min(100, pct));
      const filled = Math.round((clamped / 100) * width);
      const empty = width - filled;
      const bar = `${'#'.repeat(filled)}${'-'.repeat(empty)}`;
      const colored = clamped === 0 ? green(bar) : clamped >= 50 ? red(bar) : yellow(bar);
      return `[${colored}]`;
    },
  };
}
