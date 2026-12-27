/**
 * Every call the SDK's services make must be a served operation: its method
 * and path match a line of one of the two REST route tables. The calls are
 * read from the source, so a call on a branch no unit test drives counts too,
 * and a path this test cannot resolve is a failure, not a pass.
 *
 * unserved-calls.json lists the calls known to have no route. It only
 * shrinks: a new unserved call fails, and so does an entry that is served or
 * gone.
 */

import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, it, expect } from 'vitest';

const servicesDir = fileURLToPath(new URL('..', import.meta.url));
const repoRoot = fileURLToPath(new URL('../../../../../', import.meta.url));
const routeTables = [
  'pkg/webservice/v1/testdata/routes.golden',
  'pkg/api/daemon/testdata/daemon_routes.golden',
];

/** Stands for a run-time value inside a path. */
const HOLE = '{}';

type Env = Map<string, () => string[]>;
interface Scope {
  file: ts.SourceFile;
  cls: ts.ClassDeclaration | undefined;
  fn: ts.Node | undefined;
  env: Env;
}

class Unresolved extends Error {}

const files = readdirSync(servicesDir, { recursive: true, encoding: 'utf8' })
  .filter((name) => name.endsWith('.ts') && !name.includes('__tests__'))
  .sort()
  .map((name) => ts.createSourceFile(name, readFileSync(servicesDir + name, 'utf8'), ts.ScriptTarget.Latest, true));

function find<T extends ts.Node>(root: ts.Node, match: (n: ts.Node) => n is T): T[] {
  const found: T[] = [];
  const visit = (n: ts.Node): void => {
    if (match(n)) {found.push(n);}
    ts.forEachChild(n, visit);
  };
  visit(root);
  return found;
}

/** The value of a call made in a scope: every string its returns can give. */
function evalCall(fn: ts.MethodDeclaration | ts.FunctionDeclaration, args: readonly ts.Expression[], from: Scope, file: ts.SourceFile): string[] {
  const env: Env = new Map();
  fn.parameters.forEach((p, i) => {
    const value = args[i];
    env.set(p.name.getText(), () => {
      if (value) {return evalPath(value, from);}
      if (p.initializer) {return evalPath(p.initializer, from);}
      throw new Unresolved(p.name.getText());
    });
  });
  const returns = find(fn, ts.isReturnStatement).flatMap((r) => (r.expression ? [r.expression] : []));
  return returns.flatMap((r) => evalPath(r, { file, cls: from.cls, fn, env }));
}

function evalIdentifier(name: string, scope: Scope): string[] {
  const bound = scope.env.get(name);
  if (bound) {return bound();}
  if (scope.fn) {
    const local = find(scope.fn, ts.isVariableDeclaration).filter((d) => d.name.getText() === name);
    const assigned = find(scope.fn, ts.isBinaryExpression).filter(
      (b) => b.operatorToken.kind === ts.SyntaxKind.EqualsToken && b.left.getText() === name
    );
    const values = [...local.flatMap((d) => (d.initializer ? [d.initializer] : [])), ...assigned.map((b) => b.right)];
    if (values.length > 0) {return values.flatMap((v) => evalPath(v, scope));}
  }
  for (const file of [scope.file, ...files]) {
    for (const st of file.statements.filter(ts.isVariableStatement)) {
      const init = st.declarationList.declarations.find((d) => d.name.getText() === name)?.initializer;
      if (init) {return evalPath(init, { file, cls: undefined, fn: undefined, env: new Map() });}
    }
  }
  throw new Unresolved(name);
}

function basePath(scope: Scope): string[] {
  const ctor = scope.cls?.members.find(ts.isConstructorDeclaration);
  const base = ctor && find(ctor, ts.isCallExpression).find((c) => c.expression.kind === ts.SyntaxKind.SuperKeyword)?.arguments[1];
  if (!base) {throw new Unresolved('basePath');}
  return evalPath(base, { ...scope, fn: ctor, env: new Map() });
}

function join(left: string[], right: string[]): string[] {
  return left.flatMap((l) => right.map((r) => l + r));
}

/** One part of a longer path: a run-time value there is a hole. */
function evalPart(e: ts.Expression, scope: Scope): string[] {
  try {
    return evalPath(e, scope);
  } catch (err) {
    if (err instanceof Unresolved) {return [HOLE];}
    throw err;
  }
}

function stripParentheses(e: ts.Expression): ts.Expression {
  return ts.isParenthesizedExpression(e) ? stripParentheses(e.expression) : e;
}

/**
 * The parts of the array that `array.join(...)` is called on, one entry for
 * each element. The array is written in place or held in a local const, and is
 * an array literal or a `.map(...)` of one; a mapped element is a hole, because
 * the callback changes its value. Undefined for any other expression.
 */
function joinedParts(array: ts.Expression, scope: Scope): string[][] | undefined {
  let value = stripParentheses(array);
  if (ts.isIdentifier(value) && scope.fn) {
    const name = value.text;
    const local = find(scope.fn, ts.isVariableDeclaration).find(
      (d) => d.name.getText() === name && (ts.getCombinedNodeFlags(d) & ts.NodeFlags.Const) !== 0
    );
    if (!local?.initializer) {return undefined;}
    value = stripParentheses(local.initializer);
  }
  let mapped = false;
  if (ts.isCallExpression(value) && ts.isPropertyAccessExpression(value.expression) && value.expression.name.text === 'map') {
    mapped = true;
    value = stripParentheses(value.expression.expression);
  }
  if (!ts.isArrayLiteralExpression(value) || value.elements.some(ts.isSpreadElement)) {return undefined;}
  return value.elements.map((element) => (mapped ? [HOLE] : evalPart(element, scope)));
}

function evalPath(e: ts.Expression, scope: Scope): string[] {
  if (ts.isStringLiteralLike(e)) {return [e.text];}
  if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e)) {return evalPath(e.expression, scope);}
  if (ts.isConditionalExpression(e)) {return [...evalPath(e.whenTrue, scope), ...evalPath(e.whenFalse, scope)];}
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    return join(evalPath(e.left, scope), evalPart(e.right, scope));
  }
  if (ts.isIdentifier(e)) {return evalIdentifier(e.text, scope);}
  if (ts.isTemplateExpression(e)) {
    return e.templateSpans.reduce((acc, span) => {
      return join(join(acc, evalPart(span.expression, scope)), [span.literal.text]);
    }, [e.head.text]);
  }
  if (e.getText() === 'this.basePath') {return basePath(scope);}
  if (ts.isCallExpression(e)) {
    const callee = e.expression;
    const [first, second] = e.arguments;
    if (ts.isPropertyAccessExpression(callee) && callee.expression.kind === ts.SyntaxKind.ThisKeyword) {
      const name = callee.name.text;
      if (name === 'buildUrl') {return join(basePath(scope), first ? evalPath(first, scope) : ['']);}
      if (name === 'buildUrlUnder' && first) {return join(evalPath(first, scope), second ? evalPath(second, scope) : ['']);}
      const method = scope.cls?.members.filter(ts.isMethodDeclaration).find((m) => m.name.getText() === name);
      if (method) {return evalCall(method, e.arguments, scope, scope.file);}
    }
    // appendQueryParams(url, params) only adds a query to its first argument.
    if (callee.getText() === 'appendQueryParams' && first) {return evalPath(first, scope);}
    if (ts.isIdentifier(callee)) {
      for (const file of [scope.file, ...files]) {
        const fn = file.statements.filter(ts.isFunctionDeclaration).find((f) => f.name?.text === callee.text);
        if (fn) {return evalCall(fn, e.arguments, scope, file);}
      }
    }
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'join' && e.arguments.length === 1 && first && ts.isStringLiteralLike(first)) {
      const parts = joinedParts(callee.expression, scope);
      if (parts) {
        return parts.reduce((acc, part, i) => join(i === 0 ? acc : join(acc, [first.text]), part), ['']);
      }
    }
  }
  throw new Unresolved(e.getText());
}

function sdkCalls(): { calls: Map<string, string>; unresolved: string[] } {
  const calls = new Map<string, string>();
  const unresolved: string[] = [];
  for (const file of files) {
    for (const cls of file.statements.filter(ts.isClassDeclaration)) {
      for (const fn of cls.members.filter(ts.isMethodDeclaration)) {
        for (const call of find(fn, ts.isCallExpression)) {
          const callee = call.expression;
          if (!ts.isPropertyAccessExpression(callee) || callee.expression.getText() !== 'this.client') {continue;}
          const where = `${file.fileName} ${fn.name.getText()}`;
          const verb = callee.name.text.toUpperCase();
          const path = call.arguments[0];
          try {
            if (!path || !/^(GET|POST|PUT|PATCH|DELETE|HEAD)$/.test(verb)) {throw new Unresolved(call.getText());}
            for (const url of evalPath(path, { file, cls, fn, env: new Map() })) {
              const operation = `${verb} ${url.replace(/\?.*$/s, '')}`;
              calls.set(`${where}: ${operation}`, operation);
            }
          } catch (err) {
            if (!(err instanceof Unresolved)) {throw err;}
            unresolved.push(`${where}: ${err.message}`);
          }
        }
      }
    }
  }
  return { calls, unresolved };
}

/** A route line as a pattern; a hole in a call matches only a route variable. */
function routePattern(line: string): RegExp {
  const [method = '', path = ''] = line.split(' ');
  const body = path
    .replace(/\{\w+(:(?:[^{}]|\{[^{}]*\})*)?\}/g, (_v, re?: string) => (re === ':.+' || re === ':.*' ? '<many>' : '<one>'))
    .replace(/[.*+?^$()|[\]\\{}]/g, '\\$&')
    .replace(/<many>/g, '.+')
    .replace(/<one>/g, '[^/]+');
  return new RegExp(`^${method === 'ANY' ? '[A-Z]+' : method} ${body}$`);
}

const routes = routeTables
  .flatMap((table) => readFileSync(repoRoot + table, 'utf8').split('\n'))
  .filter((line) => /^[A-Z]+ \//.test(line))
  .map(routePattern);

function isServed(operation: string): boolean {
  const served = operation.replace(' /v1/', ' /api/v1/');
  return routes.some((route) => route.test(served));
}

const known = JSON.parse(
  readFileSync(fileURLToPath(new URL('./unserved-calls.json', import.meta.url)), 'utf8')
) as string[];

describe('the SDK calls served routes', () => {
  const { calls, unresolved } = sdkCalls();

  it('resolves the method and path of every call', () => {
    expect(unresolved).toEqual([]);
    expect(calls.size).toBeGreaterThan(400);
  });

  it('tells a served operation from an unserved one', () => {
    expect(isServed('PUT /v1/kms/keys/{}/status')).toBe(true);
    expect(isServed('PATCH /v1/kms/keys/{}/status')).toBe(false);
    expect(isServed('GET /v1/ca/crl/download')).toBe(false);
  });

  it('resolves a path joined from an array to one segment for each element', () => {
    const vip = '/v1/sdn/gateway/lb/vips/{}/{}/{}';
    expect(calls.get(`gateway-service.ts getVIP: GET ${vip}`)).toBe(`GET ${vip}`);
    expect(calls.get(`gateway-service.ts removeVIP: DELETE ${vip}`)).toBe(`DELETE ${vip}`);
    expect(calls.get(`gateway-service.ts setVIPBackends: PUT ${vip}/backends`)).toBe(`PUT ${vip}/backends`);
  });

  it('makes no unserved call beyond the known list, which holds no stale entry', () => {
    const unserved = [...calls].filter(([, operation]) => !isServed(operation)).map(([call]) => call);
    expect(unserved.sort()).toEqual(known);
  });
});
