package rebirth.core;

import java.util.*;

/**
 * Builds and resolves class hierarchies across recovered ClassModels.
 * Performs topological sorting, merges multiple vtables for the same class,
 * and detects multiple and virtual inheritance relationships.
 */
public class HierarchyBuilder {

    private final Map<String, ClassModel> classesByName = new LinkedHashMap<>();

    public HierarchyBuilder() {
    }

    public void addClass(ClassModel model) {
        if (model == null || model.getDemangledName() == null) {
            return;
        }

        String name = model.getDemangledName();
        if (classesByName.containsKey(name)) {
            // Merge secondary vtables and methods into existing class model
            ClassModel existing = classesByName.get(name);
            for (var vtable : model.getVtableAddresses()) {
                existing.addVtableAddress(vtable);
            }
            existing.addVirtualMethods(model.getVirtualMethods());
            for (var base : model.getBaseClasses()) {
                boolean alreadyPresent = existing.getBaseClasses().stream()
                        .anyMatch(b -> b.getName().equals(base.getName()));
                if (!alreadyPresent) {
                    existing.addBaseClass(base);
                }
            }
        } else {
            classesByName.put(name, model);
        }
    }

    public void addClasses(Collection<ClassModel> models) {
        for (ClassModel model : models) {
            addClass(model);
        }
    }

    public Collection<ClassModel> getClasses() {
        return Collections.unmodifiableCollection(classesByName.values());
    }

    public ClassModel getClass(String demangledName) {
        return classesByName.get(demangledName);
    }

    /**
     * Returns classes sorted in topological order: base classes appear before derived classes.
     */
    public List<ClassModel> getTopologicallySortedClasses() {
        List<ClassModel> result = new ArrayList<>();
        Set<String> visited = new HashSet<>();
        Set<String> visiting = new HashSet<>();

        for (ClassModel model : classesByName.values()) {
            if (!visited.contains(model.getDemangledName())) {
                dfs(model, visited, visiting, result);
            }
        }

        return result;
    }

    private void dfs(ClassModel current, Set<String> visited, Set<String> visiting, List<ClassModel> result) {
        String name = current.getDemangledName();
        visiting.add(name);

        for (ClassModel.BaseClassInfo baseInfo : current.getBaseClasses()) {
            ClassModel baseModel = classesByName.get(baseInfo.getName());
            if (baseModel != null && !visited.contains(baseInfo.getName())) {
                if (!visiting.contains(baseInfo.getName())) {
                    dfs(baseModel, visited, visiting, result);
                }
            }
        }

        visiting.remove(name);
        visited.add(name);
        result.add(current);
    }

    /**
     * Returns immediate derived classes for a given base class name.
     */
    public List<ClassModel> getDerivedClasses(String baseClassName) {
        List<ClassModel> derived = new ArrayList<>();
        for (ClassModel model : classesByName.values()) {
            for (ClassModel.BaseClassInfo base : model.getBaseClasses()) {
                if (base.getName().equals(baseClassName)) {
                    derived.add(model);
                    break;
                }
            }
        }
        return derived;
    }
}
