package it.polito.verefoo.resilience;

import java.util.Collections;
import java.util.List;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import it.polito.verefoo.graph.SecurityRequirement;
import it.polito.verefoo.graph.FlowPathMF;
import it.polito.verefoo.graph.MaximalFlow;
import it.polito.verefoo.allocation.AllocationNodeMF;
import it.polito.verefoo.jaxb.PName;

/**
 * A candidate flow f in F_r, i.e. a maximal flow along one forwarding path of requirement r.
 * For a complete reachability requirement a candidate flow is a whole path, whose maximal flows must all be unblocked.
 */
public class CandidateFlow {
	final SecurityRequirement requirement;
	final FlowPathMF flowPath;
	final List<Integer> maximalFlowIds;
	final String id;

	CandidateFlow(SecurityRequirement requirement, FlowPathMF flowPath, List<Integer> maximalFlowIds) {
		this.requirement = requirement;
		this.flowPath = flowPath;
		this.maximalFlowIds = maximalFlowIds;
		this.id = "r" + requirement.getIdRequirement() + "_p" + flowPath.getIdFlow() + "_m"
			+ maximalFlowIds.toString().replaceAll("[\\[\\] ]", "").replace(',', '-');
	}

	public List<AllocationNodeMF> path() {
		return flowPath.getPath();
	}

	// Phi(f): candidate fate classes on the path
	public Set<String> candidateClasses(FateLabelling fl) {
		Set<String> s = new LinkedHashSet<>();
		for (AllocationNodeMF n : path()) {
			String c = fl.classOf(n.getNode().getName());
			if (c != null)
				s.add(c);
		}
		return s;
	}

	// Enumerates F_r for a requirement
	public static List<CandidateFlow> of(SecurityRequirement sr) {
		List<CandidateFlow> out = new ArrayList<>();
		boolean complete = sr.getOriginalProperty().getName() == PName.COMPLETE_REACHABILITY_PROPERTY;
		for (FlowPathMF fp : sr.getFlowsMapMF().values()) {
			Map<Integer, MaximalFlow> mfs = fp.getMaximalFlowsMap();
			List<Integer> ids = new ArrayList<>(mfs.keySet());
			Collections.sort(ids);
			if (complete) {
				out.add(new CandidateFlow(sr, fp, ids));
			} else {
				for (Integer m : ids)
					out.add(new CandidateFlow(sr, fp, Collections.singletonList(m)));
			}
		}
		return out;
	}

	@Override
	public String toString() {
		StringBuilder sb = new StringBuilder(id).append(" [");
		for (AllocationNodeMF n : path())
			sb.append(n.getNode().getName()).append(' ');
		return sb.toString().trim() + "]";
	}  
}
