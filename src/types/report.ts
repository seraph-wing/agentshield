import { Finding } from './findings';

export interface CompositeScore {
  value: number;
  breakdown: Record<string, number>;
  // Set when the score may understate risk because a stage failed or the target was not found.
  incomplete?: string[];
}

export interface StageReport {
  stageId: string;
  stageName: string;
  findings: Finding[];
  duration: number;
  error: string | null;
  metadata?: Record<string, unknown>;
}

export interface ScanResult {
  target: string;
  timestamp: string;
  stages: StageReport[];
  compositeScore: CompositeScore;
}
