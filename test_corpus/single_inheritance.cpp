#include <iostream>
#include <string>

namespace Sample {

class Base {
protected:
    int m_baseId;
    int m_flags;

public:
    Base(int id, int flags) : m_baseId(id), m_flags(flags) {}
    virtual ~Base() {
        std::cout << "~Base(" << m_baseId << ")\n";
    }

    virtual void speak() {
        std::cout << "Base::speak ID=" << m_baseId << "\n";
    }

    virtual int calculate(int x) {
        return m_baseId * x + m_flags;
    }
};

class Derived : public Base {
private:
    float m_ratio;
    void* m_context;

public:
    Derived(int id, int flags, float ratio, void* ctx)
        : Base(id, flags), m_ratio(ratio), m_context(ctx) {}

    virtual ~Derived() override {
        std::cout << "~Derived ratio=" << m_ratio << "\n";
    }

    virtual void speak() override {
        std::cout << "Derived::speak ratio=" << m_ratio << " ctx=" << m_context << "\n";
    }

    virtual void computeExtra() {
        std::cout << "Derived::computeExtra\n";
    }
};

} // namespace Sample

int main() {
    Sample::Base* obj = new Sample::Derived(42, 1, 3.14f, nullptr);
    obj->speak();
    int res = obj->calculate(2);
    delete obj;
    return res;
}
