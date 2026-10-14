"""
Gradle dependency resolution: gradle.lockfile, build.gradle(.kts) and the
version catalog. Gradle packages are OSV "Maven" packages named group:artifact.

The OSV lookup is mocked; cloud sessions cannot reach api.osv.dev.
"""
from __future__ import annotations

from pathlib import Path

from app.scanners.ecosystems import parse_lockfile, parse_manifest
from app.scanners.python import deps as deps_module
from app.scanners.python.deps import DepsScanner

GRADLE_LOCK = """\
# This is a Gradle generated file for dependency locking.
# Manual edits can break the build and are not advised.
# This file is expected to be part of source control.
com.fasterxml.jackson.core:jackson-databind:2.13.0=compileClasspath,runtimeClasspath
org.yaml:snakeyaml:1.30=runtimeClasspath
junit:junit:4.12=testCompileClasspath,testRuntimeClasspath
org.projectlombok:lombok:1.18.20=annotationProcessor,compileClasspath
com.google.guava:guava:31.0-jre=testRuntimeClasspath
com.google.guava:guava:32.1.0-jre=runtimeClasspath
empty=
"""

BUILD_GRADLE_KTS = """\
plugins {
    id("org.springframework.boot") version "2.7.18"
    kotlin("jvm") version "1.9.0"
}

val ktorVersion = "2.3.0"

dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("io.ktor:ktor-server-core:$ktorVersion")
    implementation("com.squareup.okhttp3:okhttp:4.9.0")
    implementation(platform("software.amazon.awssdk:bom:2.20.0"))
    implementation("software.amazon.awssdk:s3")
    implementation("org.apache.commons:commons-text:1.+")
    implementation(libs.jackson.databind)
    // implementation("org.commented:out:1.0.0")
    testImplementation("org.mockito:mockito-core:3.0.0")
}
"""

BUILD_GRADLE_GROOVY = """\
ext.log4jVersion = '2.14.1'

dependencies {
    implementation 'org.apache.logging.log4j:log4j-core:' + log4jVersion
    implementation "org.apache.logging.log4j:log4j-api:${log4jVersion}"
    compileOnly group: 'javax.servlet', name: 'servlet-api', version: '2.5'
    testImplementation 'junit:junit:4.12'
    classpath 'com.android.tools.build:gradle:7.0.0'
}
"""

VERSION_CATALOG = """\
[versions]
jackson = "2.13.0"
kotlin = { strictly = "1.9.0" }

[libraries]
jackson-databind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }
okhttp = "com.squareup.okhttp3:okhttp:4.9.0"
kotlin-stdlib = { group = "org.jetbrains.kotlin", name = "kotlin-stdlib", version.ref = "kotlin" }
retrofit = { module = "com.squareup.retrofit2:retrofit" }

[plugins]
spring = { id = "org.springframework.boot", version = "3.2.0" }
"""


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_gradle_lockfile(tmp_path: Path):
    ecosystem, packages = parse_lockfile(_write(tmp_path / "gradle.lockfile", GRADLE_LOCK))
    assert ecosystem == "Maven"
    assert packages["com.fasterxml.jackson.core:jackson-databind"] == "2.13.0"
    assert packages["org.yaml:snakeyaml"] == "1.30"
    assert packages["junit:junit"] == "4.12"
    # Locked twice: the version that ships wins over the test-only one.
    assert packages["com.google.guava:guava"] == "32.1.0-jre"
    assert "empty" not in "".join(packages)


def test_build_gradle_kts(tmp_path: Path):
    ecosystem, pinned, loose = parse_manifest(_write(tmp_path / "build.gradle.kts", BUILD_GRADLE_KTS))
    assert ecosystem == "Maven"
    assert pinned == {
        # The Spring Boot plugin's version is every managed boot artifact's version.
        "org.springframework.boot:spring-boot": "2.7.18",
        "org.springframework.boot:spring-boot-starter-web": "2.7.18",
        "io.ktor:ktor-server-core": "2.3.0",
        "com.squareup.okhttp3:okhttp": "4.9.0",
        "software.amazon.awssdk:bom": "2.20.0",
        "org.mockito:mockito-core": "3.0.0",
    }
    # BOM-managed and dynamic versions are reported, never guessed.
    assert loose == {"software.amazon.awssdk:s3", "org.apache.commons:commons-text"}


def test_build_gradle_groovy(tmp_path: Path):
    _, pinned, loose = parse_manifest(_write(tmp_path / "build.gradle", BUILD_GRADLE_GROOVY))
    assert pinned == {
        "org.apache.logging.log4j:log4j-api": "2.14.1",
        "javax.servlet:servlet-api": "2.5",
        "junit:junit": "4.12",
    }
    # `'...:' + log4jVersion` is string concatenation, not a literal version.
    assert loose == {"org.apache.logging.log4j:log4j-core"}


def test_version_catalog(tmp_path: Path):
    ecosystem, pinned, loose = parse_manifest(_write(tmp_path / "gradle" / "libs.versions.toml", VERSION_CATALOG))
    assert ecosystem == "Maven"
    assert pinned == {
        "com.fasterxml.jackson.core:jackson-databind": "2.13.0",
        "com.squareup.okhttp3:okhttp": "4.9.0",
        "org.jetbrains.kotlin:kotlin-stdlib": "1.9.0",
    }
    assert loose == {"com.squareup.retrofit2:retrofit"}


def _scan(tmp_path: Path, monkeypatch, advisories: dict[str, list[dict]]):
    monkeypatch.setattr(deps_module, "_query_osv",
                        lambda name, version, ecosystem="PyPI": advisories.get(name, []))
    return DepsScanner(tmp_path).scan()


def _advisory(vuln_id: str) -> dict:
    return {
        "id": vuln_id,
        "summary": "Something bad",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "99.0"}]}]}],
    }


def test_test_only_gradle_packages_are_dev_scope(tmp_path: Path, monkeypatch):
    """junit only feeds tests, so it does not ship; snakeyaml does."""
    _write(tmp_path / "gradle.lockfile", GRADLE_LOCK)
    findings = _scan(tmp_path, monkeypatch, {
        "junit:junit": [_advisory("GHSA-junit")],
        "org.yaml:snakeyaml": [_advisory("GHSA-yaml")],
    })
    junit = next(f for f in findings if f.title.startswith("junit:junit@"))
    yaml = next(f for f in findings if f.title.startswith("org.yaml:snakeyaml@"))
    assert "(dev only)" in junit.title
    assert junit.severity == "medium"   # critical, lowered two steps
    assert "(dev only)" not in yaml.title
    assert yaml.severity == "critical"


def test_a_package_tests_use_in_one_module_and_ship_in_another_is_runtime(tmp_path: Path, monkeypatch):
    _write(tmp_path / "core" / "gradle.lockfile", "junit:junit:4.12=testRuntimeClasspath\n")
    _write(tmp_path / "testkit" / "gradle.lockfile", "junit:junit:4.12=runtimeClasspath\n")
    findings = _scan(tmp_path, monkeypatch, {"junit:junit": [_advisory("GHSA-junit")]})
    junit = next(f for f in findings if f.title.startswith("junit:junit@"))
    assert "(dev only)" not in junit.title


def test_spring_boot_2_plugin_is_end_of_life(tmp_path: Path, monkeypatch):
    """No lockfile, versionless starters: the plugin version is still enough."""
    _write(tmp_path / "build.gradle.kts", BUILD_GRADLE_KTS)
    findings = _scan(tmp_path, monkeypatch, {})
    assert any("Spring Boot" in f.title for f in findings), [f.title for f in findings]
