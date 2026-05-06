#!/usr/bin/env node
import { VulnerabilityMcpServer } from './server.js';

const server = new VulnerabilityMcpServer();
server.run().catch(error => {
  console.error('Fatal error running server:', error);
  process.exit(1);
});
