/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const SIGNAL_WORKFLOW_FILE = 'pr_signal.yml';
const SIGNAL_WORKFLOW_PATH = '.github/workflows/pr_signal.yml';
const SHA_RE = /^[0-9a-f]{40}$/;
const DEFAULT_LOOKBACK_DAYS = 7;

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * Fetches `.github/workflows/pr_signal.yml` at an immutable commit SHA on
 * `owner/repo`, rejecting symlinks/directories/submodules and failing closed
 * on all errors (including HTTP 404).
 */
async function fetchSignalFile({ github, owner, repo, ref }) {
  try {
    const resp = await github.rest.repos.getContent({
      owner,
      repo,
      path: SIGNAL_WORKFLOW_PATH,
      ref,
    });
    const data = resp && resp.data;
    if (
      !data ||
      Array.isArray(data) ||
      data.type !== 'file' ||
      typeof data.sha !== 'string' ||
      !SHA_RE.test(data.sha) ||
      typeof data.content !== 'string'
    ) {
      return {
        status: 'invalid',
        reason: `unexpected getContent response (type=${data && data.type}) at ${ref}`,
      };
    }
    return {
      status: 'file',
      sha: data.sha,
      bytes: Buffer.from(data.content, data.encoding || 'base64'),
    };
  } catch (err) {
    return {
      status: 'error',
      reason: err ? err.message : String(err),
    };
  }
}

/**
 * Verifies that the immutable commit `run.head_sha` contains an unmodified
 * `.github/workflows/pr_signal.yml` relative to its merge base with `master`
 * (or matches `master`'s current `trustedSignalHash` byte-for-byte).
 *
 * Inspecting the immutable commit SHA directly on `owner/repo` eliminates
 * TOCTOU races from force-pushing between PR lookup and file inspection,
 * avoids GitHub's `pulls.listFiles` 3,000-file truncation limit, and fails
 * closed on any 404 or API error (including forks predating `pr_signal.yml`).
 */
async function isSignalWorkflowUnmodified({
  github,
  owner,
  repo,
  run,
  trustedSignalHash,
  core,
}) {
  let mergeBaseSha;
  try {
    const compareResp = await github.rest.repos.compareCommitsWithBasehead({
      owner,
      repo,
      basehead: `master...${run.head_sha}`,
    });
    mergeBaseSha =
      compareResp &&
      compareResp.data &&
      compareResp.data.merge_base_commit &&
      compareResp.data.merge_base_commit.sha;
  } catch (err) {
    core.warning(
      `Skipping run ${run.id}: failed to compare master...${run.head_sha}: ${err.message}`
    );
    return false;
  }

  if (typeof mergeBaseSha !== 'string' || !SHA_RE.test(mergeBaseSha)) {
    core.warning(
      `Skipping run ${run.id}: unable to resolve merge_base_commit for ${run.head_sha}`
    );
    return false;
  }

  const headFile = await fetchSignalFile({
    github,
    owner,
    repo,
    ref: run.head_sha,
  });
  if (headFile.status !== 'file') {
    core.warning(
      `Skipping run ${run.id}: unable to verify ${SIGNAL_WORKFLOW_PATH} at ${run.head_sha}: ${headFile.reason}`
    );
    return false;
  }

  // Fast path: head's regular file matches current master byte-for-byte.
  if (sha256(headFile.bytes) === trustedSignalHash) {
    return true;
  }

  const baseFile = await fetchSignalFile({
    github,
    owner,
    repo,
    ref: mergeBaseSha,
  });
  if (baseFile.status !== 'file') {
    core.warning(
      `Skipping run ${run.id}: unable to verify ${SIGNAL_WORKFLOW_PATH} at merge base ${mergeBaseSha}: ${baseFile.reason}`
    );
    return false;
  }

  // Unmodified relative to merge base on master: 3-way merge keeps master's file.
  if (headFile.sha === baseFile.sha) {
    return true;
  }

  core.warning(
    `Skipping run ${run.id}: commit ${run.head_sha} modifies ${SIGNAL_WORKFLOW_PATH} relative to merge base ${mergeBaseSha}`
  );
  return false;
}

/**
 * Lists recent pending (`action_required`) runs of `.github/workflows/pr_signal.yml`,
 * loads open PRs once into an in-memory map keyed by `head.sha`, and approves each
 * run whose associated open PR targets `master` and whose immutable `head_sha`
 * contains an unmodified `.github/workflows/pr_signal.yml`.
 */
async function approvePrSignal({
  github,
  context,
  core,
  trustedWorkflowPath = path.resolve(SIGNAL_WORKFLOW_PATH),
  nowMs = Date.now(),
  lookbackDays = DEFAULT_LOOKBACK_DAYS,
}) {
  const { owner, repo } = context.repo;
  const trustedSignalHash = sha256(fs.readFileSync(trustedWorkflowPath));

  const cutoffIso = new Date(nowMs - lookbackDays * 24 * 60 * 60 * 1000)
    .toISOString()
    .replace(/\.\d{3}Z$/, 'Z');

  const runs = await github.paginate(github.rest.actions.listWorkflowRuns, {
    owner,
    repo,
    workflow_id: SIGNAL_WORKFLOW_FILE,
    event: 'pull_request',
    status: 'action_required',
    created: `>=${cutoffIso}`,
    per_page: 100,
  });

  const pendingRuns = runs.filter(
    (run) =>
      run.path === SIGNAL_WORKFLOW_PATH &&
      run.event === 'pull_request' &&
      run.conclusion === 'action_required'
  );

  if (pendingRuns.length === 0) {
    core.info('No pending PR Signal workflow runs requiring approval.');
    return { approved: [], skipped: [] };
  }

  core.info(
    `Found ${pendingRuns.length} pending PR Signal run(s) awaiting approval.`
  );

  const openPulls = await github.paginate(github.rest.pulls.list, {
    owner,
    repo,
    state: 'open',
    per_page: 100,
  });
  const openPrsBySha = new Map();
  for (const pr of openPulls) {
    const sha = pr && pr.head && pr.head.sha;
    if (sha && SHA_RE.test(sha)) {
      if (!openPrsBySha.has(sha)) {
        openPrsBySha.set(sha, []);
      }
      openPrsBySha.get(sha).push(pr);
    }
  }

  const shaVerificationCache = new Map();
  const approved = [];
  const skipped = [];

  for (const run of pendingRuns) {
    try {
      if (
        run.head_repository &&
        run.head_repository.full_name === `${owner}/${repo}`
      ) {
        core.info(`Skipping run ${run.id}: not from a fork repository`);
        skipped.push(run.id);
        continue;
      }

      if (!run.head_sha || !SHA_RE.test(run.head_sha)) {
        core.warning(`Skipping run ${run.id}: invalid head_sha`);
        skipped.push(run.id);
        continue;
      }

      const openPrs = openPrsBySha.get(run.head_sha) || [];
      if (openPrs.length === 0) {
        core.info(
          `Skipping run ${run.id}: no open PR with current head ${run.head_sha}`
        );
        skipped.push(run.id);
        continue;
      }

      const nonMasterPr = openPrs.find(
        (pr) => !pr.base || pr.base.ref !== 'master'
      );
      if (nonMasterPr) {
        core.warning(
          `Skipping run ${run.id} (PR #${nonMasterPr.number}): target base branch '${nonMasterPr.base ? nonMasterPr.base.ref : ''}' is not master`
        );
        skipped.push(run.id);
        continue;
      }

      let unmodified;
      if (shaVerificationCache.has(run.head_sha)) {
        unmodified = shaVerificationCache.get(run.head_sha);
      } else {
        unmodified = await isSignalWorkflowUnmodified({
          github,
          owner,
          repo,
          run,
          trustedSignalHash,
          core,
        });
        shaVerificationCache.set(run.head_sha, unmodified);
      }
      if (!unmodified) {
        skipped.push(run.id);
        continue;
      }

      await github.rest.actions.approveWorkflowRun({
        owner,
        repo,
        run_id: run.id,
      });
      approved.push(run.id);
      core.info(
        `Approved PR Signal run ${run.id} for PR(s) #${openPrs.map((p) => p.number).join(', #')}`
      );
    } catch (err) {
      skipped.push(run.id);
      core.warning(`Failed to approve PR Signal run ${run.id}: ${err.message}`);
    }
  }

  return { approved, skipped };
}

function readTrustedContributors(reviewersPath) {
  const lines = fs.readFileSync(reviewersPath, 'utf8').split(/\r?\n/);
  const start = lines.findIndex((l) => /^trustedContributors:[ \t]*(?:#.*)?$/.test(l));
  const users = new Set();
  for (let i = start + 1; start !== -1 && i < lines.length && !/^\S/.test(lines[i]); i++) {
    const m = lines[i].match(/^[ \t]+-[ \t]+['"]?([A-Za-z0-9-]+)['"]?[ \t]*(?:#.*)?$/);
    if (m) users.add(m[1].toLowerCase());
  }
  return users;
}

const PROTECTED_PREFIXES = ['.github/workflows/', '.github/actions/', '.test-infra/actions/'];
const PROTECTED_FILES = new Set(['.asf.yaml', '.github/REVIEWERS.yml']);
const isProtected = (p) =>
  Boolean(p) && (PROTECTED_FILES.has(p) || PROTECTED_PREFIXES.some((pre) => p.startsWith(pre)));
const isTrustedUser = (u, trusted) =>
  u?.type === 'User' && typeof u.login === 'string' && trusted.has(u.login.toLowerCase());

async function approveTrustedRuns({
  github, context, core,
  reviewersPath = path.resolve('.github/REVIEWERS.yml'),
  nowMs = Date.now(), lookbackDays = DEFAULT_LOOKBACK_DAYS,
}) {
  const trusted = readTrustedContributors(reviewersPath);
  if (trusted.size === 0) return { approved: [], skipped: [] };

  const { owner, repo } = context.repo;
  const cutoff = new Date(nowMs - lookbackDays * 86400_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const pulls = await github.paginate(github.rest.pulls.list, { owner, repo, state: 'open', base: 'master', per_page: 100 });
  const approved = [];
  const skipped = [];

  for (const pr of pulls) {
    const sha = pr.head?.sha;
    const headRepo = pr.head?.repo?.full_name;
    if (
      pr.draft || pr.base?.ref !== 'master' || !SHA_RE.test(sha || '') ||
      !headRepo || headRepo === `${owner}/${repo}` || !pr.head?.ref ||
      !isTrustedUser(pr.user, trusted) || !isTrustedUser(pr.head.repo.owner, trusted)
    ) continue;

    const runs = await github.paginate(github.rest.actions.listWorkflowRunsForRepo, {
      owner, repo, event: 'pull_request', status: 'action_required', head_sha: sha, created: `>=${cutoff}`, per_page: 100,
    });
    const pending = runs.filter(
      (r) => r.event === 'pull_request' && r.conclusion === 'action_required' &&
        r.head_sha === sha && r.path?.startsWith('.github/workflows/') && r.path !== SIGNAL_WORKFLOW_PATH &&
        r.head_repository?.full_name === headRepo && r.head_branch === pr.head.ref
    );
    const toApprove = pending.filter((r) => isTrustedUser(r.actor, trusted) && isTrustedUser(r.triggering_actor, trusted));
    skipped.push(...pending.filter((r) => !toApprove.includes(r)).map((r) => r.id));
    if (toApprove.length === 0) continue;

    let files;
    try {
      const { data } = await github.rest.repos.compareCommitsWithBasehead({ owner, repo, basehead: `master...${sha}` });
      files = data?.files;
    } catch (err) {
      core.warning(`Skipping PR #${pr.number} (${sha}): compare failed: ${err.message}`);
    }
    if (!Array.isArray(files) || files.length >= 300 || files.some((f) => isProtected(f.filename) || isProtected(f.previous_filename))) {
      core.warning(`Skipping PR #${pr.number} (${sha}): modifies protected path or diff unavailable/truncated`);
      skipped.push(...toApprove.map((r) => r.id));
      continue;
    }
    for (const r of toApprove) {
      try {
        await github.rest.actions.approveWorkflowRun({ owner, repo, run_id: r.id });
        approved.push(r.id);
      } catch (err) {
        skipped.push(r.id);
        core.warning(`Failed to approve run ${r.id}: ${err.message}`);
      }
    }
  }
  return { approved, skipped };
}

approvePrSignal.SIGNAL_WORKFLOW_PATH = SIGNAL_WORKFLOW_PATH;
approvePrSignal.DEFAULT_LOOKBACK_DAYS = DEFAULT_LOOKBACK_DAYS;
approvePrSignal.fetchSignalFile = fetchSignalFile;
approvePrSignal.isSignalWorkflowUnmodified = isSignalWorkflowUnmodified;
approvePrSignal.readTrustedContributors = readTrustedContributors;
approvePrSignal.approveTrustedRuns = approveTrustedRuns;

module.exports = approvePrSignal;
