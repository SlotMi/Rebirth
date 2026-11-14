#include <iostream>

namespace Engine {

class Renderable {
protected:
    int m_layer;

public:
    Renderable(int layer) : m_layer(layer) {}
    virtual ~Renderable() {
        std::cout << "~Renderable\n";
    }

    virtual void draw() {
        std::cout << "Renderable::draw layer=" << m_layer << "\n";
    }
};

class Transformable {
protected:
    float m_posX;
    float m_posY;

public:
    Transformable(float x, float y) : m_posX(x), m_posY(y) {}
    virtual ~Transformable() {
        std::cout << "~Transformable\n";
    }

    virtual void translate(float dx, float dy) {
        m_posX += dx;
        m_posY += dy;
    }
};

class Entity : public Renderable, public Transformable {
private:
    int m_entityId;
    int m_health;

public:
    Entity(int id, int health, int layer, float x, float y)
        : Renderable(layer), Transformable(x, y), m_entityId(id), m_health(health) {}

    virtual ~Entity() override {
        std::cout << "~Entity(" << m_entityId << ")\n";
    }

    virtual void draw() override {
        std::cout << "Entity::draw ID=" << m_entityId << " pos=(" << m_posX << "," << m_posY << ")\n";
    }

    virtual void takeDamage(int dmg) {
        m_health -= dmg;
    }
};

} // namespace Engine

int main() {
    Engine::Entity* ent = new Engine::Entity(101, 100, 2, 10.0f, 20.0f);
    ent->draw();
    ent->translate(5.0f, -5.0f);
    ent->takeDamage(25);
    delete ent;
    return 0;
}
