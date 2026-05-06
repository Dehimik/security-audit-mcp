import { z } from 'zod';

export const SeveritySchema = z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']);
export type Severity = z.infer<typeof SeveritySchema>;

export interface VulnerabilityReport {
  id: string;
  source: string;
  severity: Severity;
  title: string;
  description: string;
  affected: string[];
  fixedIn?: string;
  links: string[];
}

export interface Package {
  name: string;
  version: string;
  ecosystem: string;
}
