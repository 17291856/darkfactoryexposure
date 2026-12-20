import {
  cmpStr,
  compareTuple,
  slaDaysForSeverity,
  versionInRanges,
} from './validation.js';

/**
 * Computes the number of days (1..7) until the next maintenance window strictly after `day`.
 * Precondition: `windows` is a non-empty array of integers in 0..6 and `day % 7` is in `windows`.
 */
export function nextWindowGap(day, windows) {
  const dow = day % 7;
  for (let g = 1; g <= 7; g++) {
    const nextDow = (dow + g) % 7;
    if (windows.includes(nextDow)) return g;
  }
  return 7;
}

/**
 * Expected exploit multiplier in milli-units (exact BigInt):
 * - Already exploited: 10,000 (10.0x certain)
 * - Unexploited: 1,000 + 2 * likelihood (1.0x .. 3.0x based on per-mille exploit likelihood)
 */
function exploitFactorMilli(adv) {
  if (adv.exploited_day !== null) return 10000n;
  return 1000n + 2n * BigInt(adv.likelihood);
}

/**
 * Sum of overdue multipliers over horizon days t = day .. day + horizonDays - 1.
 * Day t is overdue (5x) iff t > fix_by.
 */
function overdueSumOverHorizon(day, horizonDays, fixBy) {
  const endDay = day + horizonDays - 1;
  if (endDay <= fixBy) {
    return BigInt(horizonDays);
  }
  if (day > fixBy) {
    return 5n * BigInt(horizonDays);
  }
  const normalDays = fixBy - day + 1;
  const overdueDays = horizonDays - normalDays;
  return BigInt(normalDays) + 5n * BigInt(overdueDays);
}

/**
 * Exact BigInt day-0 deterministic weight of an open exposure on `day`.
 */
function immediateWeight(criticality, adv, day, fixBy) {
  const exploit = adv.exploited_day !== null && adv.exploited_day <= day ? 10n : 1n;
  const overdue = day > fixBy ? 5n : 1n;
  return BigInt(criticality) * BigInt(adv.severity) * exploit * overdue;
}

/**
 * Exact BigInt expected horizon risk (in milli-weight-days) of an exposure over `horizonDays`.
 */
function expectedHorizonRisk(criticality, adv, day, horizonDays, fixBy) {
  const crit = BigInt(criticality);
  const sev = BigInt(adv.severity);
  const expFactor = exploitFactorMilli(adv);
  const ovSum = overdueSumOverHorizon(day, horizonDays, fixBy);
  return crit * sev * expFactor * ovSum;
}

/**
 * Quarter-Loss optimized daily upgrade planner strictly obeying Stage 1 Rules 3 & 4:
 * - Rule 3: Only deployments with `day % 7` in `windows`, only packages the deployment runs,
 *   only to a released version strictly newer than running version, at most `slots` upgrades,
 *   at most one upgrade per (deployment, package).
 * - Rule 4: Fewer than `slots` upgrades ONLY when no further upgrade allowed by Rule 3
 *   would close at least one open exposure.
 *
 * Output `upgrades` is deterministically sorted by (deployment_id asc, package asc).
 */
export function computeOptimizedPlan(state, day, slots) {
  if (slots === 0) {
    return [];
  }

  const dayOfWeek = day % 7;

  // Group open exposures by deployment_id -> package -> [exposure, ...]
  // Only include deployments whose windows include day % 7.
  const openByDepPkg = new Map();
  for (const exp of state.exposures.values()) {
    const dep = state.deployments.get(exp.deployment_id);
    if (!dep || !dep.windows.includes(dayOfWeek)) continue;
    const adv = state.advisories.get(exp.advisory_id);
    if (!adv) continue;

    let pkgMap = openByDepPkg.get(dep.deployment_id);
    if (!pkgMap) {
      pkgMap = new Map();
      openByDepPkg.set(dep.deployment_id, pkgMap);
    }
    let list = pkgMap.get(adv.package);
    if (!list) {
      list = [];
      pkgMap.set(adv.package, list);
    }
    list.push({ exp, adv });
  }

  if (openByDepPkg.size === 0) {
    return [];
  }

  // Cache per-package sorted releases (desc) and their matching advisories so even
  // max-scale planning completes in a few milliseconds.
  const pkgAnalysisCache = new Map();
  function getPkgReleasesDesc(pkg) {
    let cached = pkgAnalysisCache.get(pkg);
    if (cached) return cached;

    const relMap = state.releasesByPackage.get(pkg);
    const advList = state.advisoriesByPackage.get(pkg) || [];
    if (!relMap || relMap.size === 0) {
      cached = { releasesDesc: [], advList };
      pkgAnalysisCache.set(pkg, cached);
      return cached;
    }

    const releasesDesc = [];
    for (const rel of relMap.values()) {
      const matchingAdvIds = new Set();
      let sig = '';
      for (let i = 0; i < advList.length; i++) {
        const adv = advList[i];
        if (versionInRanges(rel.versionTuple, adv.ranges)) {
          matchingAdvIds.add(adv.advisory_id);
          sig += i + ',';
        }
      }
      releasesDesc.push({
        version: rel.version,
        versionTuple: rel.versionTuple,
        matchingAdvIds,
        sig,
      });
    }
    // Sort descending by numeric semantic version so highest version in any
    // advisory-equivalence class is seen first.
    releasesDesc.sort((a, b) => compareTuple(b.versionTuple, a.versionTuple));
    cached = { releasesDesc, advList };
    pkgAnalysisCache.set(pkg, cached);
    return cached;
  }

  const candidates = [];

  for (const [depId, pkgMap] of openByDepPkg.entries()) {
    const dep = state.deployments.get(depId);
    const gap = nextWindowGap(day, dep.windows);
    const penaltyHorizon = gap < 7 ? 7 : gap;

    for (const [pkg, openItems] of pkgMap.entries()) {
      const runningRel = dep.packages.get(pkg);
      if (!runningRel) continue;
      const runTuple = runningRel.versionTuple;

      const { releasesDesc, advList } = getPkgReleasesDesc(pkg);
      if (releasesDesc.length === 0) continue;

      const openAdvIds = new Set();
      for (let i = 0; i < openItems.length; i++) {
        openAdvIds.add(openItems[i].adv.advisory_id);
      }

      // Deduplicate versions > v_run by their exact advisory-match signature.
      // Because releasesDesc is sorted highest-version-first, the first version
      // with a given signature strictly dominates any lower version with the same signature.
      const seenSigs = new Set();
      let best = null;

      for (let i = 0; i < releasesDesc.length; i++) {
        const rel = releasesDesc[i];
        if (compareTuple(rel.versionTuple, runTuple) <= 0) {
          // Remaining versions are <= runTuple since sorted desc.
          break;
        }
        if (seenSigs.has(rel.sig)) continue;
        seenSigs.add(rel.sig);

        let closedCount = 0;
        let savedHorizon = 0n;
        let immediateSaving = 0n;

        for (let j = 0; j < openItems.length; j++) {
          const { exp, adv } = openItems[j];
          if (!rel.matchingAdvIds.has(adv.advisory_id)) {
            closedCount++;
            savedHorizon += expectedHorizonRisk(dep.criticality, adv, day, gap, exp.fix_by);
            immediateSaving += immediateWeight(dep.criticality, adv, day, exp.fix_by);
          }
        }

        // Must close at least 1 open exposure to be useful / eligible for Rule 4.
        if (closedCount === 0) continue;

        // Penalize any NEW exposure opened by moving to `rel.version`.
        let newlyOpenedCount = 0;
        let openedPenalty = 0n;
        let immediateOpened = 0n;

        if (rel.matchingAdvIds.size > 0) {
          for (let j = 0; j < advList.length; j++) {
            const adv = advList[j];
            if (openAdvIds.has(adv.advisory_id)) continue;
            if (rel.matchingAdvIds.has(adv.advisory_id)) {
              newlyOpenedCount++;
              const newFixBy = day + slaDaysForSeverity(adv.severity);
              // Opening a new exposure costs at least its horizon risk plus a future slot
              // to clean up, so weight over max(gap, 7) days.
              openedPenalty += expectedHorizonRisk(dep.criticality, adv, day, penaltyHorizon, newFixBy);
              immediateOpened += immediateWeight(dep.criticality, adv, day, newFixBy);
            }
          }
        }

        const netSaving = savedHorizon - openedPenalty;
        const netImmediate = immediateSaving - immediateOpened;

        if (
          best === null ||
          netSaving > best.netSaving ||
          (netSaving === best.netSaving && netImmediate > best.netImmediate) ||
          (netSaving === best.netSaving &&
            netImmediate === best.netImmediate &&
            closedCount > best.closedCount) ||
          (netSaving === best.netSaving &&
            netImmediate === best.netImmediate &&
            closedCount === best.closedCount &&
            newlyOpenedCount < best.newlyOpenedCount) ||
          (netSaving === best.netSaving &&
            netImmediate === best.netImmediate &&
            closedCount === best.closedCount &&
            newlyOpenedCount === best.newlyOpenedCount &&
            compareTuple(rel.versionTuple, best.versionTuple) > 0)
        ) {
          best = {
            deployment_id: depId,
            package: pkg,
            version: rel.version,
            versionTuple: rel.versionTuple,
            netSaving,
            netImmediate,
            closedCount,
            newlyOpenedCount,
          };
        }
      }

      if (best !== null) {
        candidates.push(best);
      }
    }
  }

  // Rank candidates by highest net expected Quarter-Loss saving first.
  // Because ALL candidates that close >= 1 open exposure are retained, selecting
  // top min(slots, candidates.length) strictly satisfies Rule 4!
  candidates.sort((a, b) => {
    if (a.netSaving !== b.netSaving) return a.netSaving > b.netSaving ? -1 : 1;
    if (a.netImmediate !== b.netImmediate) return a.netImmediate > b.netImmediate ? -1 : 1;
    if (a.closedCount !== b.closedCount) return b.closedCount - a.closedCount;
    if (a.newlyOpenedCount !== b.newlyOpenedCount) return a.newlyOpenedCount - b.newlyOpenedCount;
    const depCmp = cmpStr(a.deployment_id, b.deployment_id);
    if (depCmp !== 0) return depCmp;
    return cmpStr(a.package, b.package);
  });

  const selected = candidates.slice(0, slots).map((c) => ({
    deployment_id: c.deployment_id,
    package: c.package,
    version: c.version,
  }));

  selected.sort((a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.package, b.package));
  return selected;
}
