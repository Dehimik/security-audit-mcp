import { BaseProvider } from './providers/base-provider.js';
import type { VulnerabilityReport, Package } from './types.js';

export class AggregatorEngine {
  constructor(private providers: BaseProvider[]) {}

  async auditDependencies(packages: Package[]): Promise<VulnerabilityReport[]> {
    const allResults = await Promise.all(
      this.providers.map(p => p.auditDependencies(packages))
    );
    return this.deduplicate(allResults.flat());
  }

  async searchByPattern(query: string, language?: string): Promise<VulnerabilityReport[]> {
    const allResults = await Promise.all(
      this.providers.map(p => p.searchByPattern(query, language))
    );
    return this.deduplicate(allResults.flat());
  }

  private deduplicate(reports: VulnerabilityReport[]): VulnerabilityReport[] {
    const map = new Map<string, VulnerabilityReport>();
    reports.forEach(r => {
      const existing = map.get(r.id);
      if (existing) {
        existing.links = Array.from(new Set([...existing.links, ...r.links]));
        if (r.description.length > existing.description.length) {
          existing.description = r.description;
        }
      } else {
        map.set(r.id, { ...r });
      }
    });
    return Array.from(map.values());
  }
}
