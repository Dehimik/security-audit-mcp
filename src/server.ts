import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { AggregatorEngine } from './aggregator.js';
import { OSVProvider } from './providers/osv-provider.js';
import { NvdProvider } from './providers/nvd-provider.js';

export class VulnerabilityMcpServer {
  private server: Server;
  private aggregator: AggregatorEngine;

  constructor() {
    this.server = new Server(
      { name: 'vulnerability-lookup', version: '0.1.0' },
      { capabilities: { tools: {} } }
    );
    this.aggregator = new AggregatorEngine([
      new OSVProvider(),
      new NvdProvider()
    ]);
    this.setupTools();
  }

  private setupTools() {
    this.server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: [
        {
          name: 'audit_dependencies',
          description: 'Audit packages for known vulnerabilities',
          inputSchema: {
            type: 'object',
            properties: {
              packages: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    name: { type: 'string' },
                    version: { type: 'string' },
                    ecosystem: { type: 'string', description: 'e.g., npm, PyPI, Go' }
                  },
                  required: ['name', 'version', 'ecosystem']
                }
              }
            },
            required: ['packages']
          }
        },
        {
          name: 'search_vulnerability_by_pattern',
          description: 'Search for vulnerabilities by text pattern or keyword',
          inputSchema: {
            type: 'object',
            properties: {
              query: { type: 'string', description: 'Text pattern or keyword to search for' },
              language: { type: 'string', description: 'Optional programming language to filter by' }
            },
            required: ['query']
          }
        }
      ]
    }));

    this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
      if (request.params.name === 'audit_dependencies') {
        const { packages } = request.params.arguments as any;
        const results = await this.aggregator.auditDependencies(packages);
        return {
          content: [{ type: 'text', text: JSON.stringify(results, null, 2) }]
        };
      }

      if (request.params.name === 'search_vulnerability_by_pattern') {
        const { query, language } = request.params.arguments as any;
        const results = await this.aggregator.searchByPattern(query, language);
        return {
          content: [{ type: 'text', text: JSON.stringify(results, null, 2) }]
        };
      }

      throw new Error('Tool not found');
    });
  }

  async run() {
    const transport = new StdioServerTransport();
    await this.server.connect(transport);
    console.error('Vulnerability Lookup MCP Server running on stdio');
  }
}
