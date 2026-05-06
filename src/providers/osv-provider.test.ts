import { describe, it, expect, vi } from 'vitest';
import { OSVProvider } from './osv-provider.js';
import axios from 'axios';

vi.mock('axios');

describe('OSVProvider', () => {
  it('should audit dependencies via OSV API', async () => {
    const provider = new OSVProvider();
    const mockResponse = {
      data: {
        results: [
          {
            vulns: [
              {
                id: 'GHSA-xxxx-yyyy-zzzz',
                summary: 'Test Vulnerability',
                details: 'Details about vulnerability',
                database_specific: { severity: 'HIGH' },
                references: [{ url: 'http://example.com' }]
              }
            ]
          }
        ]
      }
    };
    (axios.post as any).mockResolvedValue(mockResponse);

    const results = await provider.auditDependencies([{ name: 'test-pkg', version: '1.0.0', ecosystem: 'npm' }]);
    expect(results[0]!.id).toBe('GHSA-xxxx-yyyy-zzzz');
    expect(results[0]!.source).toBe('OSV');
  });
});
