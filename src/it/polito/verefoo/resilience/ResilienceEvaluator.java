package it.polito.verefoo.resilience;

import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.Set;
import java.util.HashSet;
import java.util.Collection;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Random;
import java.util.stream.Collectors;
import com.microsoft.z3.Context;
import com.microsoft.z3.Model;
import com.microsoft.z3.Expr;
import com.microsoft.z3.BoolExpr;

import it.polito.verefoo.graph.SecurityRequirement;
import it.polito.verefoo.solver.NetContextMF;
import it.polito.verefoo.allocation.AllocationNodeMF;
import it.polito.verefoo.functions.PacketFilterMF;
import it.polito.verefoo.jaxb.PName;


/* Computes the resilience metrics on a configuration returned by the solver */
public class ResilienceEvaluator {
	private final ResilienceConfig config;
	private final FateLabelling labelling;
	private final List<String> phi;
	private final List<SecurityRequirement> reqs;
	private final Map<SecurityRequirement, List<EvalFlow>> flows = new HashMap<>();
	private final ResilienceReport report = new ResilienceReport();
	
	static class EvalFlow {
		CandidateFlow flow;
		boolean unblocked;
		Set<String> blockingClasses = new HashSet<>();
		Set<String> gamma = new HashSet<>();  // fate classes
	}

	public ResilienceEvaluator(Context ctx, Model model, NetContextMF nctx, ResilienceConfig config, FateLabelling labelling,
		Collection<SecurityRequirement> requirements, Collection<AllocationNodeMF> allocationNodes) {
		this.config = config;
		this.labelling = labelling;
		this.phi = labelling.classes();
		this.reqs = new ArrayList<>(requirements);

		Map<String, Boolean> allocated = new HashMap<>();
		for (AllocationNodeMF n : allocationNodes) {
			if (n.getPlacedNF() == null)
				continue;
			boolean used = model.eval(n.getPlacedNF().getUsed(), true).isTrue();
			allocated.put(n.getNode().getName(), used);
			if (n.getPlacedNF() instanceof PacketFilterMF && used) {
				report.allocatedFirewalls.add(n.getNode().getName());
				if (((PacketFilterMF) n.getPlacedNF()).isAutoplace())
					report.allocatedAutoplace++;
			}
		}
		for (SecurityRequirement sr : reqs) {
			List<EvalFlow> list = new ArrayList<>();
			for (CandidateFlow f : CandidateFlow.of(sr)) {
				EvalFlow ef = new EvalFlow();
				ef.flow = f;
				ef.unblocked = true;
				for (AllocationNodeMF n : f.path()) {
					String name = n.getNode().getName();
					boolean alloc = allocated.getOrDefault(name, false);
					String c = labelling.classOf(name);
					if (alloc && c != null)
						ef.gamma.add(c);
					if (!alloc)
						continue;
					for (int m : f.maximalFlowIds) {
						Expr d = model.eval((BoolExpr) nctx.deny.apply(n.getZ3Name(), ctx.mkInt(m)), true);
						if (d.isTrue()) {
							ef.unblocked = false;
							if (c != null)
								ef.blockingClasses.add(c);
						}
					}
				}
				list.add(ef);
			}
			flows.put(sr, list);
		}
	}

	private static boolean isIsolation(SecurityRequirement sr) {
		return sr.getOriginalProperty().getName() == PName.ISOLATION_PROPERTY;
	}

	boolean satisfiedUnder(SecurityRequirement sr, Set<String> K) {
		List<EvalFlow> fs = flows.get(sr);
		if (isIsolation(sr)) {
			for (EvalFlow f : fs) {
				boolean blockedOutsideK = false;
				for (String c : f.blockingClasses) {
					if (!K.contains(c)) {
						blockedOutsideK = true;
						break;
					}
				}
				if (!blockedOutsideK)
					return false;
			}
			return true;
		}
		for (EvalFlow f : fs) {
			if (!f.unblocked)
				continue;
			boolean hit = false;
			for (String c : f.gamma) {
				if (K.contains(c)) {
					hit = true;
					break;
				}
			}
			if (!hit)
				return true;
		}
		return false;
	}

	int fcer(SecurityRequirement sr) {
		int min = Integer.MAX_VALUE;
		for (EvalFlow f : flows.get(sr))
			min = Math.min(min, f.blockingClasses.size());
		return min == Integer.MAX_VALUE ? -1 : min - 1;
	}

	int fcpr(SecurityRequirement sr) {
		return fcprOf(unblockedGammas(sr));
	}

	private List<Set<String>> unblockedGammas(SecurityRequirement sr) {
		return flows.get(sr).stream()
							.filter(f -> f.unblocked)
							.map(f -> f.gamma)
							.collect(Collectors.toList());
	}

	public static int fcprOf(List<Set<String>> gammas) {
		List<Set<String>> g = new ArrayList<>();
		int free = 0;
		for (Set<String> s : gammas) {
			if (s.isEmpty())
				free++;
			else
				g.add(s);
		}
		return free + maxDisjoint(g, 0, new HashSet<>()) - 1;
	}

	private static int maxDisjoint(List<Set<String>> g, int i, Set<String> taken) {
		if (i == g.size())
			return 0;
		int skip = maxDisjoint(g, i + 1, taken);
		for (String c : g.get(i)) {
			if (taken.contains(c))
				return skip;
		}
		Set<String> t2 = new HashSet<>(taken);
		t2.addAll(g.get(i));
		return Math.max(skip, 1 + maxDisjoint(g, i + 1, t2));
	}

	// minimum number of fate classes hitting every set minus one
	public static int exactReachLevelOf(List<Set<String>> gammas) {
		if (gammas.isEmpty())
			return -1;
		List<String> relevant = new ArrayList<>();
		for (Set<String> s : gammas) {
			if (s.isEmpty())
				return Integer.MAX_VALUE;
			for (String c : s)
				if (!relevant.contains(c))
					relevant.add(c);
		}
		for (int size = 1; size <= relevant.size(); size++) {
			int[] idx = new int[size];
			for (int i = 0; i < size; i++)
				idx[i] = i;
			do {
				Set<String> K = new HashSet<>();
				for (int i : idx)
					K.add(relevant.get(i));
				boolean allHit = true;
				for (Set<String> s : gammas) {
					boolean hit = false;
					for (String c : s)
						if (K.contains(c)) {
							hit = true;
							break;
						}
					if (!hit) {
						allHit = false;
						break;
					}
				}
				if (allHit)
					return size - 1;
			} while (nextCombination(idx, relevant.size()));
		}
		return Integer.MAX_VALUE;  // firewall-free flow exists!
	}

	int exactLevel(SecurityRequirement sr) {
		if (!satisfiedUnder(sr, new HashSet<>()))
			return -1;
		if (isIsolation(sr))
			return fcer(sr);
		return exactReachLevelOf(unblockedGammas(sr));
	}

	private static boolean nextCombination(int[] idx, int n) {
		int k = idx.length;
		int i = k - 1;
		while (i >= 0 && idx[i] == n - k + i)
			i--;
		if (i < 0)
			return false;
		idx[i]++;
		for (int j = i + 1; j < k; j++)
			idx[j] = idx[j - 1] + 1;
		return true;
	}

	private double fractionSatisfied(Set<String> K) {
		int ok = 0;
		for (SecurityRequirement sr : reqs)
			if (satisfiedUnder(sr, K))
				ok++;
		return reqs.isEmpty() ? 1.0 : (double) ok / reqs.size();
	}

	private static double binomial(int n, int k) {
		double r = 1;
		for (int i = 1; i <= k; i++)
			r = r * (n - k + i) / i;
		return r;
	}

	// under uniform distribution, exact or sampled when too many sets..
	double rho(int j, Random rnd) {
		int n = phi.size();
		if (j > n)
			return Double.NaN;
		double total = binomial(n, j);
		long limit = config.getMaxAdverseSetsPerLevel();
		double sum = 0;
		long count = 0;
		if (total <= limit) {
			int[] idx = new int[j];
			for (int i = 0; i < j; i++)
				idx[i] = i;
			do {
				Set<String> K = new HashSet<>();
				for (int i : idx)
					K.add(phi.get(i));
				sum += fractionSatisfied(K);
				count++;
			} while (j > 0 && nextCombination(idx, n));
			report.rhoExact.put(j, true);
		} else {
			for (long s = 0; s < limit; s++) {
				BitSet chosen = new BitSet(n);
				while (chosen.cardinality() < j)
					chosen.set(rnd.nextInt(n));
				Set<String> K = new HashSet<>();
				for (int i = chosen.nextSetBit(0); i >= 0; i = chosen.nextSetBit(i + 1))
					K.add(phi.get(i));
				sum += fractionSatisfied(K);
				count++;
			}
			report.rhoExact.put(j, false);
		}
		return sum / count;
	}

	// full report
	public ResilienceReport evaluate() {
		report.config = config.toString();
		report.labelling = labelling;
		report.nFateClasses = phi.size();
		int clr = Integer.MAX_VALUE, clrExact = Integer.MAX_VALUE;
		for (SecurityRequirement sr : reqs) {
			ResilienceReport.RequirementResult rr = new ResilienceReport.RequirementResult();
			rr.id = sr.getIdRequirement();
			rr.type = sr.getOriginalProperty().getName().value();
			rr.src = sr.getOriginalProperty().getSrc();
			rr.dst = sr.getOriginalProperty().getDst();
			rr.requestedLevel = config.getMode() == ResilienceConfig.Mode.RESOURCE_CONSTRAINED
				? ResilienceReport.NO_LEVEL : config.levelFor(sr.getOriginalProperty());
			rr.nCandidateFlows = flows.get(sr).size();
			rr.nominallySatisfied = satisfiedUnder(sr, new HashSet<>());
			rr.metric = isIsolation(sr) ? fcer(sr) : fcpr(sr);
			if (!rr.nominallySatisfied)
				rr.metric = -1;
			rr.exactLevel = exactLevel(sr);
			clr = Math.min(clr, rr.metric);
			clrExact = Math.min(clrExact, rr.exactLevel);
			report.requirements.add(rr);
		}
		report.clr = clr;
		report.clrExact = clrExact;
		Random rnd = new Random(config.getSamplingSeed());
		int maxJ = config.getMaxProfileLevel() < 0 ? phi.size() : Math.min(phi.size(), config.getMaxProfileLevel());
		for (int j = 0; j <= maxJ; j++)
			report.rho.put(j, rho(j, rnd));
		return report;
	}
}
