/** Curated reference list for typosquat heuristics. Extendable via config `popularPackages`. */
export const POPULAR_PACKAGES: readonly string[] = [
  'react',
  'react-dom',
  'lodash',
  'express',
  'axios',
  'chalk',
  'commander',
  'typescript',
  'webpack',
  'vue',
  'next',
  'moment',
  'jquery',
  'underscore',
  'async',
  'request',
  'debug',
  'uuid',
  'dotenv',
  'eslint',
  'prettier',
  'jest',
  'mocha',
  'rxjs',
  'zod',
  'yargs',
  'semver',
  'glob',
  'minimist',
  'mkdirp',
  'rimraf',
  'bluebird',
  'colors',
  'inquirer',
  'body-parser',
  'cors',
  'mongoose',
  'mongodb',
  'redis',
  'pg',
  'mysql',
  'sequelize',
  'prisma',
  'socket.io',
  'ws',
  'cheerio',
  'puppeteer',
  'playwright',
  'vite',
  'rollup',
  'esbuild',
  'babel-core',
  'tslib',
  'core-js',
  'classnames',
  'redux',
  'react-redux',
  'react-router',
  'react-router-dom',
  'styled-components',
  'tailwindcss',
  'postcss',
  'autoprefixer',
  'nodemon',
  'ts-node',
  'tsx',
  'vitest',
  'chai',
  'sinon',
  'supertest',
  'fs-extra',
  'ora',
  'execa',
  'got',
  'node-fetch',
  'cross-env',
  'dayjs',
  'date-fns',
  'ramda',
  'immer',
  'jsonwebtoken',
  'bcrypt',
  'bcryptjs',
  'passport',
  'helmet',
  'morgan',
  'multer',
  'nodemailer',
  'winston',
  'pino',
  'openai',
  'langchain',
  'ajv',
  'joi',
  'yup',
  'graphql',
  'apollo-server',
  'firebase',
  'aws-sdk',
  'stripe',
  'handlebars',
  'ejs',
  'pug',
  'marked',
  'highlight.js',
  'three',
  'd3',
  'chart.js',
  'bootstrap',
  'sass',
  'less',
  'svelte',
  'angular',
  'electron',
  'zustand',
  'swr',
  'tar',
  'cheerio',
];

function damerauLevenshtein(a: string, b: string): number {
  const d: number[][] = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) (d[i] as number[])[0] = i;
  for (let j = 0; j <= b.length; j++) (d[0] as number[])[j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(
        (d[i - 1] as number[])[j]! + 1,
        (d[i] as number[])[j - 1]! + 1,
        (d[i - 1] as number[])[j - 1]! + cost,
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1])
        v = Math.min(v, (d[i - 2] as number[])[j - 2]! + 1);
      (d[i] as number[])[j] = v;
    }
  }
  return (d[a.length] as number[])[b.length] as number;
}

export interface TyposquatCandidate {
  similarTo: string;
  distance: number;
  reason: string;
}

const squash = (s: string): string => s.replace(/[-_.]/g, '');

/** Heuristic only: returns a candidate when the name is *near but not equal to* a popular package. */
export function findTyposquatCandidate(
  name: string,
  popular: readonly string[] = POPULAR_PACKAGES,
): TyposquatCandidate | undefined {
  const bare = name.startsWith('@') ? (name.split('/')[1] ?? name) : name;
  const lower = bare.toLowerCase();
  if (popular.includes(name) || popular.includes(lower)) return undefined;
  if (lower.length < 4) return undefined;
  let best: TyposquatCandidate | undefined;
  for (const p of popular) {
    if (p.length < 4) continue;
    if (squash(lower) === squash(p)) {
      return { similarTo: p, distance: 0, reason: 'differs only by separators (-, _, .)' };
    }
    const dist = damerauLevenshtein(lower, p);
    const max = p.length >= 8 ? 2 : 1;
    if (dist > 0 && dist <= max && (!best || dist < best.distance)) {
      best = { similarTo: p, distance: dist, reason: `edit distance ${dist} from "${p}"` };
    }
  }
  if (!best && name.startsWith('@')) {
    // A scoped copy of a popular unscoped name ("@evil/lodash") is a confusion pattern worth a note.
    const unscoped = popular.find((p) => p === lower);
    if (unscoped)
      return {
        similarTo: unscoped,
        distance: 0,
        reason: `scoped package sharing the name of popular package "${unscoped}"`,
      };
  }
  return best;
}
