package it.polito.verefoo.resilience;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import it.polito.verefoo.allocation.AllocationNodeMF;
import it.polito.verefoo.functions.PacketFilterMF;
import it.polito.verefoo.jaxb.Node;

/**
 * Fate labelling phi of the enforcement points.
 * For each node:
 * <ul>
 * <li>an explicit {@code fateClass} attribute fixes the class</li>
 * <li>otherwise, nodes carrying {@code implType}, {@code deployDomain} or {@code vulnClass} are grouped by the co-fate relation</li>
 * <li>a node with no annotation at all is its own class, which reduces the model to counting instances</li>
 * </ul>
 */
public class FateLabelling {
	private final Map<String, String> classOf = new TreeMap<>();
	private final Map<String, List<String>> members = new TreeMap<>();

	private FateLabelling() {
	}

	// Builds the labelling for the packet filters placed on the given allocation nodes
	public static FateLabelling build(Collection<AllocationNodeMF> nodes) {
		List<Node> enforcement = new ArrayList<>();
		for (AllocationNodeMF an : nodes) {
			if (an.getPlacedNF() instanceof PacketFilterMF)
				enforcement.add(an.getNode());
		}
		return buildFromNodes(enforcement);
	}

	public static FateLabelling buildFromNodes(Collection<Node> enforcement) {
		FateLabelling fl = new FateLabelling();
		List<Node> derived = new ArrayList<>();
		for (Node n : enforcement) {
			if (n.getFateClass() != null && !n.getFateClass().isEmpty()) {
				fl.classOf.put(n.getName(), n.getFateClass());
			} else if (n.getImplType() != null || n.getDeployDomain() != null || n.getVulnClass() != null) {
				derived.add(n);
			} else {
				fl.classOf.put(n.getName(), "inst:" + n.getName());
			}
		}

		// union-find over the annotated nodes
		Map<String, String> parent = new HashMap<>();
		for (Node n : derived)
			parent.put(n.getName(), n.getName());
		Map<String, String> firstByImpl = new HashMap<>();
		Map<String, String> firstByDomain = new HashMap<>();
		Map<String, String> firstByVuln = new HashMap<>();
		for (Node n : derived) {
			unionByKey(parent, firstByImpl, n.getImplType(), n.getName());
			unionByKey(parent, firstByDomain, n.getDeployDomain(), n.getName());
			unionByKey(parent, firstByVuln, n.getVulnClass(), n.getName());
		}
		Map<String, TreeSet<String>> comps = new TreeMap<>();
		for (Node n : derived)
			comps.computeIfAbsent(find(parent, n.getName()), x -> new TreeSet<>()).add(n.getName());
		for (TreeSet<String> comp : comps.values()) {
			String id = "auto:" + comp.first();
			for (String name : comp)
				fl.classOf.put(name, id);
		}
		for (Map.Entry<String, String> e : fl.classOf.entrySet())
			fl.members.computeIfAbsent(e.getValue(), x -> new ArrayList<>()).add(e.getKey());
		return fl;
	}

	private static void unionByKey(Map<String, String> parent, Map<String, String> first, String key, String name) {
		if (key == null || key.isEmpty())
			return;
		String other = first.putIfAbsent(key, name);
		if (other != null) {
			String a = find(parent, name), b = find(parent, other);
			if (!a.equals(b))
				parent.put(a, b);
		}
	}

	private static String find(Map<String, String> parent, String x) {
		String root = x, cur = x, next;
		while (!parent.get(root).equals(root))
			root = parent.get(root);
		while (!parent.get(cur).equals(root)) {
			next = parent.get(cur);
			parent.put(cur, root);
			cur = next;
		}
		return root;
	}

	public static FateLabelling fromMap(Map<String, String> labels, Collection<AllocationNodeMF> nodes) {
		FateLabelling fl = new FateLabelling();
		for (AllocationNodeMF an : nodes) {
			if (!(an.getPlacedNF() instanceof PacketFilterMF))
				continue;
			String name = an.getNode().getName();
			String c = labels.get(name);
			fl.classOf.put(name, c != null ? c : "inst:" + name);
		}
		for (Map.Entry<String, String> e : fl.classOf.entrySet())
			fl.members.computeIfAbsent(e.getValue(), x -> new ArrayList<>()).add(e.getKey());
		return fl;
	}

	public String classOf(String nodeName) {
		return classOf.get(nodeName);
	}

	public boolean isEnforcementPoint(String nodeName) {
		return classOf.containsKey(nodeName);
	}

	public List<String> classes() {
		return new ArrayList<>(members.keySet());
	}

	public Map<String, List<String>> getMembers() {
		return Collections.unmodifiableMap(members);
	}

	public Map<String, String> asMap() {
		return new LinkedHashMap<>(classOf);
	}

	@Override
	public String toString() {
		return "FateLabelling" + members;
	} 
}
