import { cmpStr, versionInRange } from './versions.js';

export function pkgKey(ecosystem, pkg) {
  return `${ecosystem}\0${pkg}`;
}

/**
 * Looks up the release object corresponding to a running package on a deployment
 * by ecosystem version order (orderKey), optionally filtered by acceptance cutoffSeq.
 */
export function lookupReleaseForRunning(releasesByPkg, running, cutoffSeq = Infinity) {
  const relMap = releasesByPkg.get(pkgKey(running.ecosystem, running.package));
  if (!relMap) return null;
  const rel = relMap.get(running.parsed.orderKey) || null;
  if (!rel) return null;
  if (cutoffSeq !== Infinity && (rel.seq || 0) >= cutoffSeq) return null;
  return rel;
}

/**
 * Computes the top-level `via` package names for every running package on a deployment.
 *
 * Graph G:
 * - Vertices V = running packages `(ecosystem, package)` in `packagesMap`.
 * - Directed edge `u -> v` iff `u, v in V` have the same ecosystem and the release matching
 *   `u`'s running version (with `rel.seq < cutoffSeq`) lists `v.package` in `requires`
 *   (regardless of whether `range` holds).
 * - Top-level vertex = vertex in V with in-degree 0 in G.
 * - For each `v in V`, `via(v)` = sorted (char-by-char asc, unique) list of top-level package names
 *   that can reach `v` along directed edges in G (including `v.package` when `v` is top-level;
 *   `[]` if no top-level vertex reaches `v`, e.g. pure cycles).
 *
 * Returns `Map<pkgKey, string[]>`.
 */
export function computeViaMap(packagesMap, releasesByPkg, cutoffSeq = Infinity) {
  const adj = new Map(); // uKey -> vKey[]
  const inDeg = new Map(); // pKey -> number

  for (const key of packagesMap.keys()) {
    adj.set(key, []);
    inDeg.set(key, 0);
  }

  for (const [uKey, uInfo] of packagesMap.entries()) {
    const rel = lookupReleaseForRunning(releasesByPkg, uInfo, cutoffSeq);
    if (!rel || !rel.requires || rel.requires.length === 0) continue;
    const edges = adj.get(uKey);
    for (let i = 0; i < rel.requires.length; i++) {
      const req = rel.requires[i];
      const vKey = pkgKey(uInfo.ecosystem, req.package);
      if (packagesMap.has(vKey)) {
        edges.push(vKey);
        inDeg.set(vKey, inDeg.get(vKey) + 1);
      }
    }
  }

  const viaSets = new Map();
  for (const key of packagesMap.keys()) {
    viaSets.set(key, []);
  }

  // Forward BFS from each top-level vertex (in-degree 0).
  for (const [srcKey, deg] of inDeg.entries()) {
    if (deg !== 0) continue;
    const srcPkgName = packagesMap.get(srcKey).package;
    const visited = new Set([srcKey]);
    const queue = [srcKey];
    let head = 0;
    while (head < queue.length) {
      const cur = queue[head++];
      viaSets.get(cur).push(srcPkgName);
      const nexts = adj.get(cur);
      for (let i = 0; i < nexts.length; i++) {
        const nxt = nexts[i];
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }
  }

  for (const arr of viaSets.values()) {
    arr.sort(cmpStr);
  }
  return viaSets;
}

/**
 * Checks Stage 3/4 Rule 3 requirement invariant on a deployment `dep` for a proposed map of
 * upgrades `upgradesMap` (`Map<pkgKey, releaseObj>`):
 * After `upgradesMap` is carried out together on `dep`, EVERY requirement OF an upgraded
 * package holds AND EVERY requirement ON an upgraded package holds.
 */
export function checkDeploymentUpgradesRule3(dep, upgradesMap, releasesByPkg) {
  if (upgradesMap.size === 0) return true;

  // Build effective post-upgrade parsed version + release for each running package on dep.
  const postParsed = new Map();
  const postRel = new Map();
  for (const [k, info] of dep.packages.entries()) {
    const up = upgradesMap.get(k);
    if (up) {
      postParsed.set(k, up.parsed);
      postRel.set(k, up);
    } else {
      postParsed.set(k, info.parsed);
      postRel.set(k, lookupReleaseForRunning(releasesByPkg, info));
    }
  }

  // 1. Every requirement OF an upgraded package must hold.
  for (const [uKey, uRel] of upgradesMap.entries()) {
    if (!dep.packages.has(uKey)) return false;
    const reqs = uRel.requires;
    if (!reqs || reqs.length === 0) continue;
    for (let i = 0; i < reqs.length; i++) {
      const req = reqs[i];
      const targetKey = pkgKey(uRel.ecosystem, req.package);
      const targetVer = postParsed.get(targetKey);
      if (!targetVer || !versionInRange(targetVer, req.range)) {
        return false;
      }
    }
  }

  // 2. Every requirement ON an upgraded package (from ANY running package on dep) must hold.
  for (const [, rRel] of postRel.entries()) {
    if (!rRel || !rRel.requires || rRel.requires.length === 0) continue;
    const reqs = rRel.requires;
    for (let i = 0; i < reqs.length; i++) {
      const req = reqs[i];
      const targetKey = pkgKey(rRel.ecosystem, req.package);
      if (!upgradesMap.has(targetKey)) continue;
      const targetVer = postParsed.get(targetKey);
      if (!targetVer || !versionInRange(targetVer, req.range)) {
        return false;
      }
    }
  }

  return true;
}
