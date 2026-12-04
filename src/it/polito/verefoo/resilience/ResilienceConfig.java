package it.polito.verefoo.resilience;

import java.util.Map;
import it.polito.verefoo.jaxb.NFV;
import it.polito.verefoo.jaxb.Property;
import it.polito.verefoo.jaxb.Resilience;

/**
 * Parameters of the (k,phi)-resilient synthesis.
 *
 * NONE reproduces baseline VEREFOO (the resilience metrics are still computed on the returned configuration).
 * RESILIENCE_CONSTRAINED imposes the requested levels k_r as hard constraints.
 * RESOURCE_CONSTRAINED bounds the number of allocated firewall instances by N, and maximizes resilience up to level J.
 */
public class ResilienceConfig {
	public enum Mode { NONE, RESILIENCE_CONSTRAINED, RESOURCE_CONSTRAINED }
	public enum Priority { LEX, WEIGHTED }

	private Mode mode = Mode.NONE;
	private int k = 0;
	private Integer budget = null;
	private int maxLevel = 2;
	private Priority priority = Priority.LEX;
	private int maxAdverseSetsPerLevel = 20000;
	private int maxProfileLevel = 4;
	private long samplingSeed = 12345L;
	/* Optional labelling under which the result is evaluated */
	private Map<String, String> evaluationLabels = null;
	
	public ResilienceConfig() {
	}

	public ResilienceConfig(Mode mode, int k, Integer budget, int maxLevel) {
		this.mode = mode;
		this.k = k;
		this.budget = budget;
		this.maxLevel = maxLevel;
	}

	// Reads the optional Resilience element of the input. Returns a NONE config if absent..
	public static ResilienceConfig fromNFV(NFV nfv) {
		ResilienceConfig c = new ResilienceConfig();
		if (nfv == null || nfv.getResilience() == null)
			return c;
		Resilience r = nfv.getResilience();
		if (r.getMode() != null)
			c.mode = Mode.valueOf(r.getMode().value());
		c.k = r.getK();
		c.budget = r.getBudget();
		c.maxLevel = r.getMaxLevel();
		if (r.getPriority() != null)
			c.priority = Priority.valueOf(r.getPriority().value());
		return c;
	}

	// Level k_r requested for a requirement or the default k
	public int levelFor(Property p) {
		if (p != null && p.getResilienceLevel() != null)
			return p.getResilienceLevel();
		return k;
	}

	public boolean isActive() {
		return mode != Mode.NONE;
	}

	public Map<String, String> getEvaluationLabels() {
		return evaluationLabels;
	}
	public void setEvaluationLabels(Map<String, String> l) {
		this.evaluationLabels = l;
	}

	public Mode getMode() {
		return mode;
	}
	public void setMode(Mode mode) {
		this.mode = mode;
	}

	public int getK() {
		return k;
	}
	public void setK(int k) {
		this.k = k;
	}

	public Integer getBudget() {
		return budget;
	}
	public void setBudget(Integer budget) {
		this.budget = budget;
	}

	public int getMaxLevel() {
		return maxLevel;
	}
	public void setMaxLevel(int maxLevel) {
		this.maxLevel = maxLevel;
	}

	public Priority getPriority() {
		return priority;
	}
	public void setPriority(Priority priority) {
		this.priority = priority;
	}

	public int getMaxAdverseSetsPerLevel() {
		return maxAdverseSetsPerLevel;
	}
	public void setMaxAdverseSetsPerLevel(int maxAdverseSetsPerLevel) {
		this.maxAdverseSetsPerLevel = maxAdverseSetsPerLevel;
	}

	public int getMaxProfileLevel() {
		return maxProfileLevel;
	}
	public void setMaxProfileLevel(int maxProfileLevel) {
		this.maxProfileLevel = maxProfileLevel;
	}

	public long getSamplingSeed() {
		return samplingSeed;
	}
	public void setSamplingSeed(long samplingSeed) {
		this.samplingSeed = samplingSeed;
	}

	@Override
	public String toString() {
		return "ResilienceConfig[mode=" + mode + ", k=" + k + ", budget="
			+ budget + ", J=" + maxLevel + ", priority=" + priority + "]";
	}
}
