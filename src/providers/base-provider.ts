import type { VulnerabilityReport, Package } from '../types.js';

export abstract class BaseProvider {
  abstract name: string;
  abstract auditDependencies(packages: Package[]): Promise<VulnerabilityReport[]>;
  abstract searchByPattern(query: string, language?: string): Promise<VulnerabilityReport[]>;
  abstract getDetails(id: string): Promise<VulnerabilityReport | null>;
}
