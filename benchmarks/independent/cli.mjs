import { readFileSync } from 'node:fs';
import { score } from './score.mjs';
import { reportFiles, writeReports } from './report.mjs';

const args = process.argv.slice(2);
if (args.length === 1 && args[0] === '--help') {
  console.log('Usage: node benchmarks/independent/cli.mjs MANIFEST.json PREDICTIONS.json NEW_OUTPUT_DIR');
} else {
  try {
    if (args.length !== 3) throw new Error('Expected MANIFEST.json PREDICTIONS.json NEW_OUTPUT_DIR');
    const [manifest, predictions, outputDir] = args;
    const report = score(readFileSync(manifest), readFileSync(predictions));
    writeReports(outputDir, reportFiles(report));
    console.log(`Scored ${report.results.length} tool runs across ${report.datasets.length} datasets into ${outputDir}`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
