#!/usr/bin/env node
// Historical reporting requires explicit --replay.
import { run } from '../benchmarks/independent/pipeline.mjs';

await run('enterprise-v3');
