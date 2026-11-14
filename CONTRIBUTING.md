# Contributing to Rebirth

Contributions to Rebirth are welcome! Follow these steps to set up your environment, write tests, and submit pull requests.

## Development Setup

1. **Prerequisites:**
   - JDK 17 or JDK 21
   - Gradle 8.x (or use the provided Gradle wrapper)
   - Ghidra 11.x or 12.x (optional for development; the standalone test harness compiles against Maven dependencies)

2. **Building the Extension:**
   ```bash
   ./gradlew build
   ```

3. **Packaging the Extension Zip:**
   ```bash
   ./gradlew buildExtensionZip
   ```
   The resulting distribution zip will be placed in `build/dist/`.

4. **Running Unit Tests:**
   ```bash
   ./gradlew test
   ```

## Coding Guidelines

- Keep parsing and data modeling logic cleanly separated from UI components so it remains unit-testable.
- Ensure all memory modifications are enclosed within a Ghidra program transaction.
- Respect user-defined symbols and custom data types: never overwrite existing user definitions.
- Maintain test coverage across both MSVC and Itanium ABI formats.

## Submitting Pull Requests

1. Fork the repository and create a feature branch.
2. Commit your changes with clear, descriptive commit messages.
3. Verify that all tests pass locally (`./gradlew test`).
4. Submit a Pull Request targeting the `main` branch.
