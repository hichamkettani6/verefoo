package it.polito.verefoo.resilience;

import java.util.List;
import java.util.ArrayList;
import java.util.Map;
import java.util.TreeMap;

/* Resilience metrics of a computed configuration */
public class ResilienceReport {
    public String config;
	public FateLabelling labelling;
	public int nFateClasses;
	public List<String> allocatedFirewalls = new ArrayList<>();
	public int allocatedAutoplace;
	public List<RequirementResult> requirements = new ArrayList<>();
	public int clr;
	public int clrExact;
	public Map<Integer, Double> rho = new TreeMap<>();
	public Map<Integer, Boolean> rhoExact = new TreeMap<>();
	public int nAuxPredicates = 0;
	public int nDisjointnessClauses = 0;
	public String encodingNote = "";
	public static final int NO_LEVEL = -1;
    
    public static class RequirementResult {
		public int id;
		public String type;
		public String src, dst;
		public int requestedLevel;
		public int nCandidateFlows;
		public boolean nominallySatisfied;
		public int metric;
		public int exactLevel;
	}

    public static String fmt(int v) {
		return v == Integer.MAX_VALUE ? "inf" : Integer.toString(v);
	}

    @Override
	public String toString() {
		StringBuilder sb = new StringBuilder();
		sb.append("=== Resilience report ===\n");
		sb.append(config).append('\n');
		if (!encodingNote.isEmpty())
			sb.append("encoding: ").append(encodingNote).append('\n');
		sb.append("fate classes |Phi| = ").append(nFateClasses).append(": ").append(labelling).append('\n');
		sb.append("allocated firewalls (").append(allocatedFirewalls.size()).append("): ").append(allocatedFirewalls).append('\n');
		sb.append(String.format("%-4s %-28s %-12s %-12s %3s %6s %6s %6s%n", "id", "type", "src", "dst", "k_r", "flows", "metric", "exact"));
		for (RequirementResult r : requirements)
			sb.append(String.format("%-4d %-28s %-12s %-12s %3s %6d %6s %6s%n", r.id, r.type, r.src, r.dst,
				r.requestedLevel == NO_LEVEL ? "-" : Integer.toString(r.requestedLevel), r.nCandidateFlows, fmt(r.metric), fmt(r.exactLevel)));
		sb.append("CLR = ").append(fmt(clr)).append("  (exact: ").append(fmt(clrExact)).append(")\n");
		sb.append("rho_C(j): ");
		for (Map.Entry<Integer, Double> e : rho.entrySet())
			sb.append(String.format("j=%d:%.3f  ", e.getKey(), e.getValue()));
		sb.append('\n');
		return sb.toString();
	}
}
