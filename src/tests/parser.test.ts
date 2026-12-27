import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { CodeParser } from '../core/parser.js';

describe('CodeParser', () => {
  const parser = new CodeParser();

  it('parses TypeScript AST symbols, calls, routes, SQL refs, and complexity', () => {
    const code = `
import { helper } from './helper.js';

/** Service for orders. */
export class OrderService extends BaseService implements IOrder {
  async create(x: number, y: number): Promise<number> {
    if (x > 0 && y > 0) {
      return helper(x + y);
    }
    const q = "SELECT * FROM orders JOIN users ON orders.user_id = users.id";
    // fakeCall() inside a comment must be ignored
    const msg = "anotherFake() inside string must be ignored";
    return q.length + msg.length;
  }
}

export interface IOrder {
  create(x: number, y: number): Promise<number>;
}

export type OrderId = string;

export const formatOrder = (id: OrderId) => id.trim();

app.post('/api/orders', (req: unknown, res: unknown) => {
  return formatOrder('1');
});
`;
    const parsed = parser.parseContent('src/orders.ts', code);
    const byName = new Map(parsed.nodes.map((n) => [n.name, n]));

    assert.equal(byName.get('OrderService')?.type, 'class');
    assert.equal(byName.get('OrderService')?.exported, true);
    assert.equal(byName.get('OrderService.create')?.type, 'method');
    assert.equal(byName.get('OrderService.create')?.complexity, 3); // base + if + &&
    assert.equal(byName.get('IOrder')?.type, 'interface');
    assert.equal(byName.get('OrderId')?.type, 'type_alias');
    assert.equal(byName.get('formatOrder')?.type, 'function');
    assert.equal(byName.get('POST /api/orders')?.type, 'endpoint');

    assert.ok(parsed.edges.some((e) => e.type === 'imports' && e.targetId === './helper.js'));
    assert.ok(parsed.edges.some((e) => e.type === 'extends' && e.targetId === 'TYPE:BaseService'));
    assert.ok(parsed.edges.some((e) => e.type === 'implements' && e.targetId === 'TYPE:IOrder'));
    assert.ok(parsed.edges.some((e) => e.type === 'calls' && e.targetId === 'CALL:helper'));
    assert.ok(!parsed.edges.some((e) => e.targetId === 'CALL:fakeCall'));
    assert.ok(!parsed.edges.some((e) => e.targetId === 'CALL:anotherFake'));
    assert.ok(parsed.edges.some((e) => e.type === 'queries' && e.targetId === 'TABLE:orders'));
    assert.ok(parsed.edges.some((e) => e.type === 'queries' && e.targetId === 'TABLE:users'));
  });

  it('does not fold nested callback complexity into enclosing function', () => {
    const code = `
export function outer(items: number[]) {
  return items.map((x) => {
    if (x > 0 && x < 10 || x === 99) {
      return x ? 1 : 0;
    }
    return 0;
  });
}
`;
    const parsed = parser.parseContent('src/nested.ts', code);
    assert.equal(parsed.nodes.find((n) => n.name === 'outer')?.complexity, 1);
  });

  it('parses Python classes, methods, routes, imports, calls, and complexity', () => {
    const code = `
from app.db import query_db
import os, sys as system

@app.get("/users")
def list_users(active):
    if active and True:
        return query_db("SELECT * FROM users")
    return []

class UserRepo(BaseRepo):
    def _private(self):
        return helper_fn()
`;
    const parsed = parser.parseContent('app/users.py', code);
    const names = parsed.nodes.map((n) => n.name);
    assert.ok(names.includes('GET /users'));
    assert.ok(names.includes('list_users'));
    assert.ok(names.includes('UserRepo'));
    assert.ok(names.includes('UserRepo._private'));
    assert.equal(parsed.nodes.find((n) => n.name === 'list_users')?.complexity, 3);
    assert.ok(parsed.edges.some((e) => e.type === 'imports' && e.targetId === 'app.db'));
    assert.ok(parsed.edges.some((e) => e.type === 'imports' && e.targetId === 'sys'));
    assert.ok(parsed.edges.some((e) => e.type === 'calls' && e.targetId === 'CALL:query_db'));
    assert.ok(parsed.edges.some((e) => e.type === 'queries' && e.targetId === 'TABLE:users'));
    assert.ok(parsed.edges.some((e) => e.type === 'extends' && e.targetId === 'TYPE:BaseRepo'));
  });

  it('parses Go functions, structs, interfaces, block imports, and calls', () => {
    const code = `
package api

import (
    "fmt"
    "myapp/db"
)

type Server struct {
    Addr string
}

type Store interface {
    Get(id string) string
}

func Handle(id string) string {
    if id == "" || len(id) > 10 {
        return ""
    }
    return fetchItem(id)
}
`;
    const parsed = parser.parseContent('api/server.go', code);
    assert.ok(parsed.nodes.some((n) => n.name === 'Server' && n.type === 'class' && n.exported));
    assert.ok(parsed.nodes.some((n) => n.name === 'Store' && n.type === 'interface'));
    assert.equal(parsed.nodes.find((n) => n.name === 'Handle')?.complexity, 3);
    assert.ok(parsed.edges.some((e) => e.type === 'imports' && e.targetId === 'myapp/db'));
    assert.ok(parsed.edges.some((e) => e.type === 'calls' && e.targetId === 'CALL:fetchItem'));
  });

  it('parses SQL tables and foreign-key REFERENCES edges', () => {
    const code = `
CREATE TABLE users (
  id INTEGER PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY,
  user_id INTEGER REFERENCES users(id)
);
`;
    const parsed = parser.parseContent('db/schema.sql', code);
    assert.ok(parsed.nodes.some((n) => n.name === 'users' && n.type === 'table'));
    assert.ok(parsed.nodes.some((n) => n.name === 'orders' && n.type === 'table'));
    assert.ok(
      parsed.edges.some(
        (e) => e.sourceId === 'db/schema.sql:TABLE:orders' && e.targetId === 'TABLE:users' && e.type === 'queries',
      ),
    );
  });
});
