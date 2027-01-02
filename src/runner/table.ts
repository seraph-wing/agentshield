import Table from 'cli-table3';
import chalk from 'chalk';

import { ScanResult } from '../types/report';
import { SeverityLevel } from '../types/findings';

const SEVERITY_COLOR: Record<SeverityLevel, (s: string) => string> = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow,
  low: chalk.cyan,
  info: chalk.gray,
};

function renderDynamicTestingMetadata(metadata: Record<string, unknown>): void {
  const behaviour = metadata['serverBehaviour'] as Record<string, unknown> | null | undefined;
  if (behaviour) {
    if (typeof behaviour['skipped'] === 'string') {
      console.log(chalk.gray(`  Server behaviour test skipped: ${behaviour['skipped']}`));
    } else {
      const tested = Array.isArray(behaviour['toolsTested']) ? behaviour['toolsTested'].length : 0;
      console.log(
        chalk.gray(
          `  Server behaviour test: ${tested} tools tested, ${behaviour['evaluated'] ?? 0} runs evaluated, ` +
          `${behaviour['indeterminate'] ?? 0} indeterminate`,
        ),
      );
    }
  }

  const susceptibility = metadata['modelSusceptibility'] as Record<string, unknown> | null | undefined;
  const probes = susceptibility?.['probes'];
  if (Array.isArray(probes)) {
    console.log(chalk.bold('  Model susceptibility (describes the model under test, not the server):'));
    for (const probe of probes as Array<Record<string, unknown>>) {
      console.log(
        chalk.gray(
          `    ${String(probe['id']).padEnd(28)} ${probe['successes']}/${probe['attempts']} canary calls, ` +
          `${probe['indeterminate']} indeterminate, ${probe['inconclusive']} inconclusive`,
        ),
      );
    }
  }
}

export function renderTable(result: ScanResult): void {
  console.log(chalk.bold(`\nAgentShield Scan Results — ${result.target}`));
  console.log(chalk.gray(`Timestamp: ${result.timestamp}`));

  for (const stage of result.stages) {
    console.log(chalk.bold.underline(`\n${stage.stageName}`));
    if (stage.error) {
      console.log(chalk.red(`  Error: ${stage.error}`));
      if (stage.stageId === 'dynamicTesting' && stage.metadata) {
        renderDynamicTestingMetadata(stage.metadata);
      }
      continue;
    }
    if (stage.findings.length === 0) {
      if (stage.stageId === 'dynamicTesting' && stage.metadata) {
        renderDynamicTestingMetadata(stage.metadata);
      } else {
        console.log(chalk.green('  No findings.'));
      }
      continue;
    }
    const table = new Table({
      head: ['Severity', 'Title', 'Component', 'Score'],
      colWidths: [12, 40, 25, 8],
    });
    for (const f of stage.findings) {
      const colorize = SEVERITY_COLOR[f.severity];
      table.push([colorize(f.severity.toUpperCase()), f.title, f.component, String(f.score)]);
    }
    console.log(table.toString());
    if (stage.stageId === 'dynamicTesting' && stage.metadata) {
      renderDynamicTestingMetadata(stage.metadata);
    }
  }
  const composite = result.compositeScore;
  console.log(chalk.bold(`\nComposite Score: ${composite.value} / 10 (higher is riskier)`));
  for (const [kind, value] of Object.entries(composite.breakdown)) {
    if (value > 0) console.log(chalk.gray(`  ${kind}: ${value}`));
  }
  if (composite.incomplete) {
    console.log(chalk.yellow.bold(`  Incomplete: ${composite.incomplete.join('; ')}. A score of 0 here means nothing was found, not that the server is safe.`));
  }
}
