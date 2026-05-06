import { describe, it, expect, vi } from 'vitest';
import { NvdProvider } from './nvd-provider.js';
import axios from 'axios';

vi.mock('axios');

describe('NvdProvider', () => {
  it('should search vulnerabilities by pattern', async () => {
    const provider = new NvdProvider();
    const mockResponse = {
      data: {
        vulnerabilities: [
          {
            cve: {
              id: 'CVE-2023-1234',
              descriptions: [{ lang: 'en', value: 'Test description' }],
              metrics: {
                cvssMetricV31: [
                  {
                    cvssData: {
                      baseSeverity: 'HIGH'
                    }
                  }
                ]
              },
              references: [{ url: 'http://example.com' }]
            }
          }
        ]
      }
    };
    (axios.get as any).mockResolvedValue(mockResponse);

    const results = await provider.searchByPattern('test query');
    expect(results[0]!.id).toBe('CVE-2023-1234');
    expect(results[0]!.source).toBe('NVD');
    expect(results[0]!.severity).toBe('HIGH');
  });

  it('should handle API errors gracefully', async () => {
    const provider = new NvdProvider();
    (axios.get as any).mockRejectedValue(new Error('API Error'));

    const results = await provider.searchByPattern('test query');
    expect(results).toEqual([]);
  });
});
