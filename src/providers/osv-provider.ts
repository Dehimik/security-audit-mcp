import axios from 'axios';
import { BaseProvider } from './base-provider.js';
import type { VulnerabilityReport, Package, Severity } from '../types.js';

export class OSVProvider extends BaseProvider {
  name = 'OSV';

  async auditDependencies(packages: Package[]): Promise<VulnerabilityReport[]> {
    const reports: VulnerabilityReport[] = [];
    const queries = packages.map(pkg => ({
      package: { name: pkg.name, ecosystem: pkg.ecosystem },
      version: pkg.version
    }));

    try {
      const response = await axios.post('https://api.osv.dev/v1/querybatch', { queries });
      const results = response.data.results || [];

      results.forEach((result: any, index: number) => {
        const pkg = packages[index];
        if (result.vulns && pkg) {
          result.vulns.forEach((vuln: any) => {
            reports.push({
              id: vuln.id,
              source: this.name,
              severity: this.mapSeverity(vuln.database_specific?.severity),
              title: vuln.summary || vuln.id,
              description: vuln.details || '',
              affected: [pkg.name],
              links: vuln.references?.map((ref: any) => ref.url) || []
            });
          });
        }
      });
    } catch (error) {
      console.error('OSV API error:', error);
    }
    return reports;
  }

  private mapSeverity(osvSeverity?: string): Severity {
    if (!osvSeverity) return 'UNKNOWN';
    const s = osvSeverity.toUpperCase();
    if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(s)) return s as Severity;
    return 'UNKNOWN';
  }

  async searchByPattern(query: string, language?: string): Promise<VulnerabilityReport[]> {
    return []; 
  }

  async getDetails(id: string): Promise<VulnerabilityReport | null> {
    try {
      const response = await axios.get(`https://api.osv.dev/v1/vulns/${id}`);
      const vuln = response.data;
      return {
        id: vuln.id,
        source: this.name,
        severity: this.mapSeverity(vuln.database_specific?.severity),
        title: vuln.summary || vuln.id,
        description: vuln.details || '',
        affected: [],
        links: vuln.references?.map((ref: any) => ref.url) || []
      };
    } catch {
      return null;
    }
  }
}
