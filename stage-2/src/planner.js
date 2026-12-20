import {
  cmpStr,
  compareParsedVersions,
  parseEcosystemVersion,
  slaDaysForSeverity,
  versionInRanges,
} from './validation.js';

const MAX_UNFROZEN_GAP = 60;

export function isFrozenInList(depFreezes, d) {
  if (!depFreezes || depFreezes.length === 0) return false;
  for (let i = 0; i < depFreezes.length; i++) {
    const f = depFreezes[i];
    if (f.from <= d && d <= f.until) return true;
  }
  return false;
}

export function isDeploymentFrozen(state, depId, d) {
  return isFrozenInList(state.freezesByDep.get(depId), d);
}

/**
 * Computes the number of days (1..MAX_UNFROZEN_GAP) until the next unfrozen maintenance
 * window strictly after `day`. Skips frozen days so deployments about to enter a freeze
 * are prioritized today.
 */
export function nextUnfrozenWindowGap(day, windows, depFreezes, maxHorizon = MAX_UNFROZEN_GAP) {
  for (let g = 1; g <= maxHorizon; g++) {
    const nextDay = day + g;
    if (windows.includes(nextDay % 7) && !isFrozenInList(depFreezes, nextDay)) {
      return g;
    }
  }
  return maxHorizon;
}

/**
 * Counts Stage 2 upgrade slots consumed by a list of upgrades:
 * - Each `plain` upgrade consumes 1 slot.
 * - Non-plain (`wren`, `heron`, `crane`) upgrades of the same `(ecosystem, package)`
 *   to the same version (by version order) share 1 slot.
 */
export function countPlanSlots(upgrades) {
  let slots = 0;
  const sharedKeys = new Set();
  for (let i = 0; i < upgrades.length; i++) {
    const u = upgrades[i];
    if (u.ecosystem === 'plain') {
      slots++;
    } else {
      const parsed = u.parsed || parseEcosystemVersion(u.ecosystem, u.version);
      const key = `${u.ecosystem}\0${u.package}\0${parsed.orderKey}`;
      if (!sharedKeys.has(key)) {
        sharedKeys.add(key);
        slots++;
      }
    }
  }
  return slots;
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

function compareActionsDesc(a, b) {
  if (a.netSaving !== b.netSaving) return a.netSaving > b.netSaving ? -1 : 1;
  if (a.netImmediate !== b.netImmediate) return a.netImmediate > b.netImmediate ? -1 : 1;
  if (a.closedCount !== b.closedCount) return b.closedCount - a.closedCount;
  if (a.newlyOpenedCount !== b.newlyOpenedCount) return a.newlyOpenedCount - b.newlyOpenedCount;
  return cmpStr(a.sortKey, b.sortKey);
}

function compareImpactsDesc(a, b) {
  if (a.netSaving !== b.netSaving) return a.netSaving > b.netSaving ? -1 : 1;
  if (a.netImmediate !== b.netImmediate) return a.netImmediate > b.netImmediate ? -1 : 1;
  if (a.closedCount !== b.closedCount) return b.closedCount - a.closedCount;
  if (a.newlyOpenedCount !== b.newlyOpenedCount) return a.newlyOpenedCount - b.newlyOpenedCount;
  return cmpStr(a.depId, b.depId);
}

function evaluateBestBundle(group) {
  let best = null;
  for (let i = 0; i < group.releaseBundles.length; i++) {
    const rb = group.releaseBundles[i];
    const good = [];
    let bestBad = null;

    for (let j = 0; j < rb.depImpacts.length; j++) {
      const imp = rb.depImpacts[j];
      if (group.assignedDeps.has(imp.depId)) continue;
      if (imp.netSaving >= 0n) {
        good.push(imp);
      } else if (bestBad === null || compareImpactsDesc(imp, bestBad) < 0) {
        bestBad = imp;
      }
    }

    let chosen;
    let netSaving = 0n;
    let netImmediate = 0n;
    let closedCount = 0;
    let newlyOpenedCount = 0;

    if (good.length > 0) {
      chosen = good;
      for (let j = 0; j < good.length; j++) {
        netSaving += good[j].netSaving;
        netImmediate += good[j].netImmediate;
        closedCount += good[j].closedCount;
        newlyOpenedCount += good[j].newlyOpenedCount;
      }
    } else if (bestBad !== null) {
      chosen = [bestBad];
      netSaving = bestBad.netSaving;
      netImmediate = bestBad.netImmediate;
      closedCount = bestBad.closedCount;
      newlyOpenedCount = bestBad.newlyOpenedCount;
    } else {
      continue;
    }

    const depIds = chosen.map((x) => x.depId).sort(cmpStr);
    const candidate = {
      kind: 'shared',
      group,
      rel: rb.rel,
      depIds,
      depCount: depIds.length,
      netSaving,
      netImmediate,
      closedCount,
      newlyOpenedCount,
      sortKey: `${group.ecosystem}\0${group.package}\0${depIds[0]}\0${rb.rel.version}`,
    };

    if (
      best === null ||
      candidate.netSaving > best.netSaving ||
      (candidate.netSaving === best.netSaving && candidate.netImmediate > best.netImmediate) ||
      (candidate.netSaving === best.netSaving &&
        candidate.netImmediate === best.netImmediate &&
        candidate.closedCount > best.closedCount) ||
      (candidate.netSaving === best.netSaving &&
        candidate.netImmediate === best.netImmediate &&
        candidate.closedCount === best.closedCount &&
        candidate.newlyOpenedCount < best.newlyOpenedCount) ||
      (candidate.netSaving === best.netSaving &&
        candidate.netImmediate === best.netImmediate &&
        candidate.closedCount === best.closedCount &&
        candidate.newlyOpenedCount === best.newlyOpenedCount &&
        candidate.depCount > best.depCount) ||
      (candidate.netSaving === best.netSaving &&
        candidate.netImmediate === best.netImmediate &&
        candidate.closedCount === best.closedCount &&
        candidate.newlyOpenedCount === best.newlyOpenedCount &&
        candidate.depCount === best.depCount &&
        compareParsedVersions(candidate.rel.parsed, best.rel.parsed) > 0) ||
      (candidate.netSaving === best.netSaving &&
        candidate.netImmediate === best.netImmediate &&
        candidate.closedCount === best.closedCount &&
        candidate.newlyOpenedCount === best.newlyOpenedCount &&
        candidate.depCount === best.depCount &&
        compareParsedVersions(candidate.rel.parsed, best.rel.parsed) === 0 &&
        cmpStr(candidate.sortKey, best.sortKey) < 0)
    ) {
      best = candidate;
    }
  }
  return best;
}

/**
 * Stage 2 Quarter-Loss optimized daily upgrade planner strictly obeying Rules 3 & 4:
 * - Rule 3: Only unfrozen deployments with `day % 7` in `windows`, only `(ecosystem, package)`
 *   the deployment runs, only to a released non-yanked version strictly newer than running,
 *   total slots used <= `slots` (non-plain upgrades of same `(ecosystem, package)` to same
 *   version share 1 slot; each `plain` upgrade consumes 1 slot), at most one upgrade per
 *   `(deployment_id, ecosystem, package)`.
 * - Rule 4: Fewer than `slots` slots ONLY when no further upgrade allowed by Rule 3 would
 *   close an open exposure.
 *
 * Output `upgrades` is deterministically sorted by `(deployment_id asc, ecosystem asc, package asc)`
 * with `version` named as released.
 */
export function computeOptimizedPlan(state, day, slots) {
  if (slots === 0) {
    return [];
  }

  const dayOfWeek = day % 7;

  // Cache per-deployment freeze-aware window gap for eligible deployments.
  const depGapCache = new Map();
  // Group open exposures by pkgKey -> depId -> [{ exp, adv }]
  const openByPkgDep = new Map();

  for (const exp of state.exposures.values()) {
    const dep = state.deployments.get(exp.deployment_id);
    if (!dep || !dep.windows.includes(dayOfWeek)) continue;

    let gapInfo = depGapCache.get(dep.deployment_id);
    if (gapInfo === undefined) {
      const depFreezes = state.freezesByDep.get(dep.deployment_id);
      if (isFrozenInList(depFreezes, day)) {
        depGapCache.set(dep.deployment_id, null);
        continue;
      }
      const gap = nextUnfrozenWindowGap(day, dep.windows, depFreezes);
      gapInfo = { gap, penaltyHorizon: gap < 7 ? 7 : gap };
      depGapCache.set(dep.deployment_id, gapInfo);
    } else if (gapInfo === null) {
      continue;
    }

    const adv = state.advisories.get(exp.advisory_id);
    if (!adv) continue;

    const pKey = `${adv.ecosystem}\0${adv.package}`;
    let depMap = openByPkgDep.get(pKey);
    if (!depMap) {
      depMap = { ecosystem: adv.ecosystem, package: adv.package, pKey, byDep: new Map() };
      openByPkgDep.set(pKey, depMap);
    }
    let list = depMap.byDep.get(dep.deployment_id);
    if (!list) {
      list = [];
      depMap.byDep.set(dep.deployment_id, list);
    }
    list.push({ exp, adv });
  }

  if (openByPkgDep.size === 0) {
    return [];
  }

  const plainCandidates = [];
  const nonPlainGroups = [];

  for (const pkgEntry of openByPkgDep.values()) {
    const { ecosystem, package: pkg, pKey, byDep } = pkgEntry;
    const relMap = state.releasesByPkg.get(pKey);
    if (!relMap || relMap.size === 0) continue;

    const advList = state.advisoriesByPkg.get(pKey) || [];

    // Collect non-yanked releases, compute advisory match signature, sort highest version first.
    const releasesDesc = [];
    for (const rel of relMap.values()) {
      if (rel.yanked) continue;
      const matchingAdvIds = new Set();
      let sig = '';
      for (let i = 0; i < advList.length; i++) {
        const adv = advList[i];
        if (versionInRanges(rel.parsed, adv.ranges)) {
          matchingAdvIds.add(adv.advisory_id);
          sig += i + ',';
        }
      }
      releasesDesc.push({
        version: rel.version,
        parsed: rel.parsed,
        orderKey: rel.orderKey,
        matchingAdvIds,
        sig,
      });
    }

    if (releasesDesc.length === 0) continue;
    releasesDesc.sort((a, b) => compareParsedVersions(b.parsed, a.parsed));

    // Deduplicate descending by exact advisory-match signature:
    // Because v_hi > v_lo with identical matchingAdvIds is strictly eligible for a superset of
    // deployments with identical exposure effects, keeping the highest version per signature is lossless.
    const uniqueReleases = [];
    const seenSigs = new Set();
    for (let i = 0; i < releasesDesc.length; i++) {
      const rel = releasesDesc[i];
      if (seenSigs.has(rel.sig)) continue;
      seenSigs.add(rel.sig);
      uniqueReleases.push(rel);
    }

    if (ecosystem === 'plain') {
      // Plain upgrades never share slots: pick best release independently per deployment.
      for (const [depId, openItems] of byDep.entries()) {
        const dep = state.deployments.get(depId);
        const running = dep.packages.get(pKey);
        if (!running) continue;
        const { gap, penaltyHorizon } = depGapCache.get(depId);

        const openAdvIds = new Set();
        for (let i = 0; i < openItems.length; i++) {
          openAdvIds.add(openItems[i].adv.advisory_id);
        }

        let best = null;
        for (let i = 0; i < uniqueReleases.length; i++) {
          const rel = uniqueReleases[i];
          if (compareParsedVersions(rel.parsed, running.parsed) <= 0) {
            // uniqueReleases is sorted descending, so all remaining are <= running.parsed
            break;
          }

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
          if (closedCount === 0) continue;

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
              compareParsedVersions(rel.parsed, best.rel.parsed) > 0)
          ) {
            best = {
              kind: 'plain',
              deployment_id: depId,
              ecosystem: 'plain',
              package: pkg,
              version: rel.version,
              rel,
              netSaving,
              netImmediate,
              closedCount,
              newlyOpenedCount,
              sortKey: `plain\0${pkg}\0${depId}\0${rel.version}`,
            };
          }
        }

        if (best !== null) {
          plainCandidates.push(best);
        }
      }
    } else {
      // Non-plain (`wren`, `heron`, `crane`): evaluate shared-slot bundles per candidate release.
      const releaseBundles = [];

      // Precompute per-deployment openAdvIds and running parsed version for this package.
      const depEntries = [];
      for (const [depId, openItems] of byDep.entries()) {
        const dep = state.deployments.get(depId);
        const running = dep.packages.get(pKey);
        if (!running) continue;
        const { gap, penaltyHorizon } = depGapCache.get(depId);
        const openAdvIds = new Set();
        for (let i = 0; i < openItems.length; i++) {
          openAdvIds.add(openItems[i].adv.advisory_id);
        }
        depEntries.push({ depId, dep, running, openItems, openAdvIds, gap, penaltyHorizon });
      }

      for (let i = 0; i < uniqueReleases.length; i++) {
        const rel = uniqueReleases[i];
        const depImpacts = [];

        for (let d = 0; d < depEntries.length; d++) {
          const { depId, dep, running, openItems, openAdvIds, gap, penaltyHorizon } = depEntries[d];
          if (compareParsedVersions(rel.parsed, running.parsed) <= 0) continue;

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
          if (closedCount === 0) continue;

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
                openedPenalty += expectedHorizonRisk(dep.criticality, adv, day, penaltyHorizon, newFixBy);
                immediateOpened += immediateWeight(dep.criticality, adv, day, newFixBy);
              }
            }
          }

          depImpacts.push({
            depId,
            closedCount,
            newlyOpenedCount,
            netSaving: savedHorizon - openedPenalty,
            netImmediate: immediateSaving - immediateOpened,
          });
        }

        if (depImpacts.length > 0) {
          releaseBundles.push({ rel, depImpacts });
        }
      }

      if (releaseBundles.length > 0) {
        const group = {
          ecosystem,
          package: pkg,
          pKey,
          assignedDeps: new Set(),
          chosenOrderKeys: new Set(),
          releaseBundles,
          best: null,
        };
        group.best = evaluateBestBundle(group);
        if (group.best !== null) {
          nonPlainGroups.push(group);
        }
      }
    }
  }

  plainCandidates.sort(compareActionsDesc);

  let plainIdx = 0;
  let slotsUsed = 0;
  const selectedUpgrades = [];

  while (slotsUsed < slots) {
    let bestAction = plainIdx < plainCandidates.length ? plainCandidates[plainIdx] : null;

    for (let i = 0; i < nonPlainGroups.length; i++) {
      const candidate = nonPlainGroups[i].best;
      if (candidate === null) continue;
      if (bestAction === null || compareActionsDesc(candidate, bestAction) < 0) {
        bestAction = candidate;
      }
    }

    if (bestAction === null) {
      break;
    }

    if (bestAction.kind === 'plain') {
      selectedUpgrades.push({
        deployment_id: bestAction.deployment_id,
        ecosystem: 'plain',
        package: bestAction.package,
        version: bestAction.version,
      });
      plainIdx++;
      slotsUsed++;
    } else {
      const { group, rel, depIds } = bestAction;
      for (let i = 0; i < depIds.length; i++) {
        selectedUpgrades.push({
          deployment_id: depIds[i],
          ecosystem: group.ecosystem,
          package: group.package,
          version: rel.version,
        });
        group.assignedDeps.add(depIds[i]);
      }
      if (!group.chosenOrderKeys.has(rel.orderKey)) {
        group.chosenOrderKeys.add(rel.orderKey);
        slotsUsed++;
      }
      group.best = evaluateBestBundle(group);
    }
  }

  selectedUpgrades.sort(
    (a, b) =>
      cmpStr(a.deployment_id, b.deployment_id) ||
      cmpStr(a.ecosystem, b.ecosystem) ||
      cmpStr(a.package, b.package)
  );
  return selectedUpgrades;
}
