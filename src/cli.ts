#!/usr/bin/env node
import process from "node:process";
import { runCli } from "./runCli.js";

// Set exitCode instead of calling process.exit() so piped stdout/stderr flush completely.
process.exitCode = await runCli(process.argv.slice(2));
