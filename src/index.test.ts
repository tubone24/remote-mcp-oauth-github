import { describe, it, expect, vi, beforeEach } from 'vitest';

// Mock environment for Cloudflare Workers
const createMockEnv = (): any => ({
  OAUTH_KV: {
    get: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
  },
  GITHUB_CLIENT_ID: 'test-client-id',
  GITHUB_CLIENT_SECRET: 'test-client-secret',
  COOKIE_ENCRYPTION_KEY: 'test-encryption-key',
  ALLOWED_USERNAMES: '',
});

const createMockContext = (): any => ({
  waitUntil: vi.fn(),
  passThroughOnException: vi.fn(),
});

describe('MCP OAuth Server', () => {
  let mockEnv: any;
  let mockCtx: any;

  beforeEach(() => {
    mockEnv = createMockEnv();
    mockCtx = createMockContext();
    vi.clearAllMocks();
  });

  describe('Health Check', () => {
    it('should return OK for /health endpoint', async () => {
      // Dynamic import to avoid top-level await issues
      const { default: worker } = await import('./index.js');

      const request = new Request('https://example.com/health');
      const response = await worker.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);
      const text = await response.text();
      expect(text).toBe('OK');
    });
  });

  describe('CORS Preflight', () => {
    it('should handle OPTIONS request', async () => {
      const { default: worker } = await import('./index.js');

      const request = new Request('https://example.com/mcp', {
        method: 'OPTIONS',
      });
      const response = await worker.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBe('*');
    });
  });

  describe('OAuth Metadata', () => {
    it('should return OAuth metadata at /.well-known/oauth-authorization-server', async () => {
      const { default: worker } = await import('./index.js');

      const request = new Request('https://example.com/.well-known/oauth-authorization-server');
      const response = await worker.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);
      const metadata = (await response.json()) as Record<string, unknown>;
      expect(metadata).toHaveProperty('issuer');
      expect(metadata).toHaveProperty('authorization_endpoint');
      expect(metadata).toHaveProperty('token_endpoint');
      expect(metadata.response_types_supported).toContain('code');
    });

    it('should return protected resource metadata', async () => {
      const { default: worker } = await import('./index.js');

      const request = new Request('https://example.com/.well-known/oauth-protected-resource');
      const response = await worker.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(200);
      const metadata = (await response.json()) as Record<string, unknown>;
      expect(metadata).toHaveProperty('resource');
      expect(metadata).toHaveProperty('mcp_version');
      expect(metadata.mcp_version).toBe('2024-11-05');
    });
  });

  describe('Client Registration', () => {
    it('should register a new client', async () => {
      const { default: worker } = await import('./index.js');

      mockEnv.OAUTH_KV.put.mockResolvedValue(undefined);

      const request = new Request('https://example.com/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          client_name: 'Test Client',
          redirect_uris: ['https://example.com/callback'],
        }),
      });

      const response = await worker.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(201);
      const data = (await response.json()) as Record<string, unknown>;
      expect(data).toHaveProperty('client_id');
      expect(data).toHaveProperty('client_secret');
      expect(data.client_name).toBe('Test Client');
      expect(mockEnv.OAUTH_KV.put).toHaveBeenCalled();
    });

    it('should reject non-POST requests', async () => {
      const { default: worker } = await import('./index.js');

      const request = new Request('https://example.com/register', {
        method: 'GET',
      });

      const response = await worker.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(405);
      const error = (await response.json()) as { error: string };
      expect(error.error).toBe('invalid_request');
    });
  });

  describe('404 Handler', () => {
    it('should return 404 for unknown paths', async () => {
      const { default: worker } = await import('./index.js');

      const request = new Request('https://example.com/unknown-path');
      const response = await worker.fetch(request, mockEnv, mockCtx);

      expect(response.status).toBe(404);
      const text = await response.text();
      expect(text).toBe('Not Found');
    });
  });
});
