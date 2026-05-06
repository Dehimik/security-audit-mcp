import axios from 'axios';
import { BaseProvider } from './base-provider.js';
import type { VulnerabilityReport, Package, Severity } from '../types.js';

export class NvdProvider extends BaseProvider {
  name = 'NVD';
  private readonly baseUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

  async auditDependencies(packages: Package[]): Promise<VulnerabilityReport[]> {
    // NVD doesn't have a batch query for specific package versions like OSV.
    // Usually, NVD is better for keyword search or looking up by CVE ID.
    // For now, we'll return empty as OSV is better for dependency auditing.
    return [];
  }

  async searchByPattern(query: string, language?: string): Promise<VulnerabilityReport[]> {
    try {
      const response = await axios.get(this.baseUrl, {
        params: {
          keywordSearch: query
        }
      });

      const vulnerabilities = response.data.vulnerabilities || [];
      return vulnerabilities.map((item: any) => {
        const cve = item.cve;
        return {
          id: cve.id,
          source: this.name,
          severity: this.extractSeverity(cve),
          title: cve.id,
          description: this.extractDescription(cve),
          affected: this.extractAffected(cve),
          links: cve.references?.map((ref: any) => ref.url) || []
        };
      });
    } catch (error) {
      console.error('NVD API error:', error);
      return [];
    }
  }

  async getDetails(id: string): Promise<VulnerabilityReport | null> {
    try {
      const response = await axios.get(this.baseUrl, {
        params: { cveId: id }
      });

      const vulnerabilities = response.data.vulnerabilities || [];
      if (vulnerabilities.length === 0) return null;

      const cve = vulnerabilities[0].cve;
      return {
        id: cve.id,
        source: this.name,
        severity: this.extractSeverity(cve),
        title: cve.id,
        description: this.extractDescription(cve),
        affected: this.extractAffected(cve),
        links: cve.references?.map((ref: any) => ref.url) || []
      };
    } catch (error) {
      console.error('NVD getDetails error:', error);
      return null;
    }
  }

  private extractSeverity(cve: any): Severity {
    const metrics = cve.metrics;
    if (!metrics) return 'UNKNOWN';

    // Try CVSS V3.1, then V3.0, then V2
    const v31 = metrics.cvssMetricV31?.[0]?.cvssData?.baseSeverity;
    if (v31) return this.mapSeverity(v31);

    const v30 = metrics.cvssMetricV30?.[0]?.cvssData?.baseSeverity;
    if (v30) return this.mapSeverity(v30);

    const v2 = metrics.cvssMetricV2?.[0]?.baseSeverity;
    if (v2) return this.mapSeverity(v2);

    return 'UNKNOWN';
  }

  private mapSeverity(s: string): Severity {
    const upper = s.toUpperCase();
    if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(upper)) return upper as Severity;
    return 'UNKNOWN';
  }

  private extractDescription(cve: any): string {
    return cve.descriptions?.find((d: any) => d.lang === 'en')?.value || '';
  }

  private extractAffected(cve: any): string[] {
    // Configurations in NVD can be complex. For a simple list, we'll try to find some names.
    const affected: string[] = [];
    cve.configurations?.forEach((config: any) => {
      config.nodes?.forEach((node: any) => {
        node.cpeMatch?.forEach((match: any) => {
          // cpe:2.3:a:vendor:product:version:...
          const parts = match.criteria.split(':');
          if (parts.length >= 5) {
            affected.push(`${parts[3]}:${parts[4]}`);
          }
        });
      });
    });
    return Array.from(new Set(affected));
  }
}
