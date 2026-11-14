#include <iostream>
#include <string>

namespace Hardware {

class Device {
protected:
    int m_deviceId;

public:
    Device(int id) : m_deviceId(id) {}
    virtual ~Device() {
        std::cout << "~Device(" << m_deviceId << ")\n";
    }

    virtual void ping() {
        std::cout << "Device::ping ID=" << m_deviceId << "\n";
    }
};

class InputDevice : virtual public Device {
protected:
    int m_inputRate;

public:
    InputDevice(int id, int rate) : Device(id), m_inputRate(rate) {}
    virtual ~InputDevice() override {}

    virtual void readInput() {
        std::cout << "InputDevice::readInput rate=" << m_inputRate << "\n";
    }
};

class OutputDevice : virtual public Device {
protected:
    int m_resolution;

public:
    OutputDevice(int id, int res) : Device(id), m_resolution(res) {}
    virtual ~OutputDevice() override {}

    virtual void writeOutput() {
        std::cout << "OutputDevice::writeOutput res=" << m_resolution << "\n";
    }
};

class TouchDisplay : public InputDevice, public OutputDevice {
private:
    float m_brightness;

public:
    TouchDisplay(int id, int rate, int res, float brightness)
        : Device(id), InputDevice(id, rate), OutputDevice(id, res), m_brightness(brightness) {}

    virtual ~TouchDisplay() override {
        std::cout << "~TouchDisplay\n";
    }

    virtual void ping() override {
        std::cout << "TouchDisplay::ping ID=" << m_deviceId << " brightness=" << m_brightness << "\n";
    }
};

} // namespace Hardware

int main() {
    Hardware::TouchDisplay* panel = new Hardware::TouchDisplay(501, 120, 1080, 0.85f);
    panel->ping();
    panel->readInput();
    panel->writeOutput();
    delete panel;
    return 0;
}
