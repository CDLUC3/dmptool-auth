import request from 'supertest';
import { beforeEach, describe, it } from '@jest/globals';
import { buildApp, resetTestState } from './helpers.js';
describe('CORS routes', () => {
  beforeEach(() => resetTestState());

  it('applies CORS policies for development and production requests', async () => {
    const { app: developmentApp } = await buildApp();
    await request(developmentApp).get('/csrf')
      .set('Origin', 'http://localhost:3000')
      .expect('Access-Control-Allow-Origin', 'http://localhost:3000')
      .expect('Access-Control-Allow-Credentials', 'true')
      .expect('Access-Control-Expose-Headers', 'X-CSRF-Token')
      .expect(200);

    const previousDomain = process.env.DOMAIN;
    process.env.DOMAIN = 'auth.example.test';
    try {
      const { app: productionApp } = await buildApp('production');
      await request(productionApp).options('/sign-up')
        .set('Origin', 'https://auth.example.test')
        .set('Access-Control-Request-Method', 'POST')
        .expect('Access-Control-Allow-Origin', 'https://auth.example.test')
        .expect('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS')
        .expect('Access-Control-Allow-Headers', 'Content-Type,Authorization,X-CSRF-Token,X-Requested-With')
        .expect(204);

      await request(productionApp).get('/csrf')
        .set('Origin', 'https://untrusted.example.test')
        .expect(500);
    } finally {
      if (previousDomain === undefined) {
        delete process.env.DOMAIN;
      } else {
        process.env.DOMAIN = previousDomain;
      }
    }
  });
});
