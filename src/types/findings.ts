export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export interface Finding {
  id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  component: string;
  score: number;
  remediation?: string;
  owaspCategory?: string;
  cveId?: string;
  // Which kind of evidence this is. Only findings with a kind count toward the composite score.
  kind?: 'content' | 'behaviour' | 'vulnerability' | 'capability' | 'configuration';
}
