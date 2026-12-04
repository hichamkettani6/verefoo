package it.polito.verefoo.resilience;

import java.util.Collection;
import java.util.List;
import java.util.ArrayList;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.Set;

import com.microsoft.z3.Context;
import com.microsoft.z3.BoolExpr;
import com.microsoft.z3.Optimize;

import it.polito.verefoo.solver.NetContextMF;
import it.polito.verefoo.graph.SecurityRequirement;
import it.polito.verefoo.allocation.AllocationNodeMF;
import it.polito.verefoo.functions.PacketFilterMF;
import it.polito.verefoo.jaxb.PName;


/* Adds the (k,phi)-resilience constraints on top of the VEREFOO MaxSMT */
public class ResilienceEncoder {

	private final Context ctx;
	private final NetContextMF nctx;
	private final ResilienceConfig config;
	private final FateLabelling labelling;
	private final Collection<SecurityRequirement> requirements;
	private final Collection<AllocationNodeMF> allocationNodes;
	private final List<BoolExpr> hard = new ArrayList<>();
	private final List<SoftClause> soft = new ArrayList<>();
	private final Map<CandidateFlow, Map<String, BoolExpr>> bVars = new LinkedHashMap<>();
	private final Map<SecurityRequirement, Map<CandidateFlow, BoolExpr>> xVars = new LinkedHashMap<>();
	public static final String VEREFOO_GROUP = "fw_auto_conf";
	private int nAuxPredicates = 0;
	private int nDisjointnessClauses = 0;
	private String priorityNote = "";

	// A soft clause with its weight and objective group
	public static class SoftClause {
		public final BoolExpr expr;
		public final int weight;
		public final String group;

		SoftClause(BoolExpr expr, int weight, String group) {
			this.expr = expr;
			this.weight = weight;
			this.group = group;
		}
	}

	public ResilienceEncoder(Context ctx, NetContextMF nctx, ResilienceConfig config, FateLabelling labelling,
		Collection<SecurityRequirement> requirements, Collection<AllocationNodeMF> allocationNodes) {
		this.ctx = ctx;
		this.nctx = nctx;
		this.config = config;
		this.labelling = labelling;
		this.requirements = requirements;
		this.allocationNodes = allocationNodes;
	}

	private boolean isIsolation(SecurityRequirement sr) {
		return sr.getOriginalProperty().getName() == PName.ISOLATION_PROPERTY;
	}
	
	private BoolExpr blocks(AllocationNodeMF n, int m) {
		return ctx.mkAnd(n.getPlacedNF().getUsed(), (BoolExpr) nctx.deny.apply(n.getZ3Name(), ctx.mkInt(m)));
	}

	// u_f: no allocated node on the path denies the flow
	private BoolExpr unblocked(CandidateFlow f) {
		List<BoolExpr> c = new ArrayList<>();
		for (int m : f.maximalFlowIds)
			for (AllocationNodeMF n : f.path())
				c.add(ctx.mkImplies(n.getPlacedNF().getUsed(), ctx.mkNot((BoolExpr) nctx.deny.apply(n.getZ3Name(), ctx.mkInt(m)))));
		return ctx.mkAnd(c.toArray(new BoolExpr[0]));
	}

	private BoolExpr classUsed(CandidateFlow f, String phi) {
		List<BoolExpr> c = new ArrayList<>();
		for (AllocationNodeMF n : f.path())
			if (phi.equals(labelling.classOf(n.getNode().getName())))
				c.add(n.getPlacedNF().getUsed());
		return c.isEmpty() ? ctx.mkFalse() : ctx.mkOr(c.toArray(new BoolExpr[0]));
	}

	// Builds all auxiliary predicates and constraints
	public void build() {
		for (SecurityRequirement sr : requirements) {
			List<CandidateFlow> flows = CandidateFlow.of(sr);
			if (isIsolation(sr)) {
				for (CandidateFlow f : flows) {
					Map<String, BoolExpr> bs = new LinkedHashMap<>();
					for (String phi : f.candidateClasses(labelling)) {
						BoolExpr b = ctx.mkBoolConst("res_b_" + f.id + "_" + sanitize(phi));
						List<BoolExpr> beta = new ArrayList<>();
						for (AllocationNodeMF n : f.path())
							if (phi.equals(labelling.classOf(n.getNode().getName())))
								for (int m : f.maximalFlowIds)
									beta.add(blocks(n, m));
						hard.add(ctx.mkImplies(b, ctx.mkOr(beta.toArray(new BoolExpr[0]))));
						bs.put(phi, b);
						nAuxPredicates++;
					}
					bVars.put(f, bs);
				}
			} else {
				Map<CandidateFlow, BoolExpr> xs = new LinkedHashMap<>();
				for (CandidateFlow f : flows) {
					BoolExpr x = ctx.mkBoolConst("res_x_" + f.id);
					hard.add(ctx.mkImplies(x, unblocked(f)));
					xs.put(f, x);
					nAuxPredicates++;
				}
				List<CandidateFlow> fl = new ArrayList<>(xs.keySet());
				for (int i = 0; i < fl.size(); i++) {
					for (int j = i + 1; j < fl.size(); j++) {
						CandidateFlow f = fl.get(i), g = fl.get(j);
						Set<String> shared = f.candidateClasses(labelling);
						shared.retainAll(g.candidateClasses(labelling));
						for (String phi : shared) {
							hard.add(ctx.mkNot(ctx.mkAnd(xs.get(f), xs.get(g), classUsed(f, phi), classUsed(g, phi))));
							nDisjointnessClauses++;
						}
					}
				}
				xVars.put(sr, xs);
			}
		}

		switch (config.getMode()) {
			case RESILIENCE_CONSTRAINED:
				for (SecurityRequirement sr : requirements) {
					int kr = config.levelFor(sr.getOriginalProperty());
					if (kr >= 1)
						hard.add(levelReached(sr, kr));
				}
				break;
			case RESOURCE_CONSTRAINED:
				if (config.getBudget() != null) {
					List<BoolExpr> allocated = new ArrayList<>();
					for (AllocationNodeMF n : allocationNodes)
						if (n.getPlacedNF() instanceof PacketFilterMF && ((PacketFilterMF) n.getPlacedNF()).isAutoplace())
							allocated.add(n.getPlacedNF().getUsed());
					if (!allocated.isEmpty())
						hard.add(ctx.mkAtMost(allocated.toArray(new BoolExpr[0]), config.getBudget()));
				}
				for (int j = 1; j <= config.getMaxLevel(); j++)
					for (SecurityRequirement sr : requirements)
						soft.add(new SoftClause(levelReached(sr, j), 1, "res_level_" + j));
				break;
			default:
				break;
		}
	}

	// Level-j condition of a requirement
	private BoolExpr levelReached(SecurityRequirement sr, int j) {
		if (isIsolation(sr)) {
			List<BoolExpr> perFlow = new ArrayList<>();
			for (Map.Entry<CandidateFlow, Map<String, BoolExpr>> e : bVars.entrySet()) {
				if (e.getKey().requirement != sr)
					continue;
				BoolExpr[] bs = e.getValue().values().toArray(new BoolExpr[0]);
				perFlow.add(bs.length < j + 1 ? ctx.mkFalse() : ctx.mkAtLeast(bs, j + 1));
			}
			return ctx.mkAnd(perFlow.toArray(new BoolExpr[0]));
		}
		BoolExpr[] xs = xVars.get(sr).values().toArray(new BoolExpr[0]);
		return xs.length < j + 1 ? ctx.mkFalse() : ctx.mkAtLeast(xs, j + 1);
	}	

	/**
	 * Adds the hard constraints and the resilience objectives to the solver.
	 * Must be called before declaring the other VEREFOO's soft constraints,
	 * so that with LEX priority the resilience objectives come first in z3's lexicographic order.
	 *
	 * @param verefooSoftWeightBound is the total positive weight of VEREFOO's soft clauses
	 */
	public void addTo(Optimize solver, long verefooSoftWeightBound) {
		solver.Add(hard.toArray(new BoolExpr[0]));
		if (soft.isEmpty()) {
			priorityNote = "hard constraints only (resilience-constrained)";
			return;
		}
		if (config.getPriority() == ResilienceConfig.Priority.WEIGHTED) {
			int nR = requirements.size();
			int J = config.getMaxLevel();
			long[] w = new long[J + 2];
			long tail = 0;
			boolean overflow = false;
			for (int j = J; j >= 1; j--) {
				w[j] = (long) nR * tail + verefooSoftWeightBound + 1;
				tail += w[j];
				if (w[j] > Integer.MAX_VALUE || w[j] < 0)
					overflow = true;
			}
			if (!overflow) {
				for (SoftClause s : soft) {
					int j = Integer.parseInt(s.group.substring("res_level_".length()));
					solver.AssertSoft(s.expr, (int) w[j], VEREFOO_GROUP);
				}
				priorityNote = "WEIGHTED, W=" + verefooSoftWeightBound;
				return;
			}
			priorityNote = "WEIGHTED requested but w_1 exceeds the 32-bit weight of the z3 API (W="
				+ verefooSoftWeightBound + "); falling back to LEX";
			System.out.println("[resilience] " + priorityNote);
		}
		for (SoftClause s : soft)
			solver.AssertSoft(s.expr, s.weight, s.group);
		if (priorityNote.isEmpty())
			priorityNote = "LEX (one objective per level)";
	}

	private static String sanitize(String s) {
		return s.replaceAll("[^A-Za-z0-9_]", "_");
	}

	public List<BoolExpr> getHard() {
		return hard;
	}

	public List<SoftClause> getSoft() {
		return soft;
	}

	public int getNAuxPredicates() {
		return nAuxPredicates;
	}

	public int getNDisjointnessClauses() {
		return nDisjointnessClauses;
	}

	public String getPriorityNote() {
		return priorityNote;
	}
	
	public FateLabelling getLabelling() {
		return labelling;
	}
}
