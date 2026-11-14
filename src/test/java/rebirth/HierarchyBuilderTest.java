package rebirth;

import org.junit.jupiter.api.Test;
import rebirth.core.ClassModel;
import rebirth.core.HierarchyBuilder;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class HierarchyBuilderTest {

    @Test
    void testTopologicalOrderingSingleInheritance() {
        HierarchyBuilder builder = new HierarchyBuilder();

        ClassModel derived = new ClassModel("Derived");
        derived.addBaseClass(new ClassModel.BaseClassInfo("Base", 0, false, false));

        ClassModel base = new ClassModel("Base");

        builder.addClass(derived);
        builder.addClass(base);

        List<ClassModel> sorted = builder.getTopologicallySortedClasses();
        assertEquals(2, sorted.size());

        // Base must appear before Derived in topological sort
        int baseIdx = sorted.indexOf(base);
        int derivedIdx = sorted.indexOf(derived);
        assertTrue(baseIdx < derivedIdx, "Base should precede Derived in topological ordering");
    }

    @Test
    void testDiamondInheritance() {
        HierarchyBuilder builder = new HierarchyBuilder();

        ClassModel base = new ClassModel("Base");

        ClassModel left = new ClassModel("Left");
        left.addBaseClass(new ClassModel.BaseClassInfo("Base", 0, true, false));

        ClassModel right = new ClassModel("Right");
        right.addBaseClass(new ClassModel.BaseClassInfo("Base", 0, true, false));

        ClassModel diamond = new ClassModel("Diamond");
        diamond.addBaseClass(new ClassModel.BaseClassInfo("Left", 0, false, false));
        diamond.addBaseClass(new ClassModel.BaseClassInfo("Right", 8, false, false));

        builder.addClass(diamond);
        builder.addClass(left);
        builder.addClass(right);
        builder.addClass(base);

        List<ClassModel> sorted = builder.getTopologicallySortedClasses();
        assertEquals(4, sorted.size());

        int baseIdx = sorted.indexOf(base);
        int leftIdx = sorted.indexOf(left);
        int rightIdx = sorted.indexOf(right);
        int diamondIdx = sorted.indexOf(diamond);

        assertTrue(baseIdx < leftIdx);
        assertTrue(baseIdx < rightIdx);
        assertTrue(leftIdx < diamondIdx);
        assertTrue(rightIdx < diamondIdx);
    }

    @Test
    void testDerivedClassesQuery() {
        HierarchyBuilder builder = new HierarchyBuilder();

        ClassModel animal = new ClassModel("Animal");
        ClassModel dog = new ClassModel("Dog");
        dog.addBaseClass(new ClassModel.BaseClassInfo("Animal", 0, false, false));
        ClassModel cat = new ClassModel("Cat");
        cat.addBaseClass(new ClassModel.BaseClassInfo("Animal", 0, false, false));

        builder.addClass(animal);
        builder.addClass(dog);
        builder.addClass(cat);

        List<ClassModel> derived = builder.getDerivedClasses("Animal");
        assertEquals(2, derived.size());
        assertTrue(derived.contains(dog));
        assertTrue(derived.contains(cat));
    }
}
