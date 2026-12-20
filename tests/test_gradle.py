"""Tests for the dependency-free Gradle / version-catalog static analysis."""

from __future__ import annotations

import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from releasegate.gradle import (  # noqa: E402
    UNRESOLVED,
    eval_literal,
    is_resolved,
    load_version_catalog,
    parse_gradle_text,
    parse_project_structure,
    strip_comments,
)

UPSTREAM = ROOT / "examples" / "upstream-sample"


def write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")
    return p


class GradleDslTest(unittest.TestCase):
    def test_strip_comments_keeps_strings_and_newlines(self) -> None:
        src = 'a = "http://x/y" // trailing\n/* block\ncomment */ b = 2\n'
        out = strip_comments(src)
        self.assertIn('"http://x/y"', out)
        self.assertNotIn("trailing", out)
        self.assertNotIn("block", out)
        self.assertEqual(out.count("\n"), src.count("\n"))

    def test_eval_literal_various(self) -> None:
        props = {"versionName": "2.3.4", "versionCode": "42"}
        variables = {"base": '"com.example"', "computed": "3 + 4"}
        self.assertEqual(eval_literal('"hello"', variables, props), "hello")
        self.assertEqual(eval_literal("'single'", variables, props), "single")
        self.assertEqual(eval_literal("123", variables, props), 123)
        self.assertEqual(eval_literal("true", variables, props), True)
        self.assertEqual(eval_literal("computed", {"computed": "7"}, props), 7)
        self.assertEqual(eval_literal('"${base}.app"', variables, props), UNRESOLVED)
        self.assertEqual(eval_literal('findProperty("versionName")', variables, props), "2.3.4")
        self.assertEqual(eval_literal('providers.gradleProperty("versionCode").get().toInt()', variables, props), 42)
        self.assertEqual(eval_literal('project.findProperty("missing")', variables, props), UNRESOLVED)
        self.assertEqual(eval_literal('"1.0" + suffix', variables, props), UNRESOLVED)
        self.assertFalse(is_resolved(UNRESOLVED))
        self.assertFalse(is_resolved(None))

    def test_block_tree_extraction(self) -> None:
        tree = parse_gradle_text(
            """
            rootProject.name = "demo"
            android {
                namespace = "com.demo"
                buildTypes {
                    release {
                        isMinifyEnabled = true
                    }
                }
            }
            """
        )
        android = [c for c in tree.children if c.name == "android"][0]
        self.assertIn('namespace = "com.demo"', android.direct)
        self.assertNotIn("isMinifyEnabled", android.direct)
        release = android.child("buildTypes").child("release")
        self.assertIn("isMinifyEnabled = true", release.direct)

    def test_catalog_loading(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write(
                root,
                "gradle/libs.versions.toml",
                """
                [versions]
                agp = "9.4.1"
                kotlin = "2.2.20"
                okhttp = "5.1.0"

                [libraries]
                androidx-core-ktx = { group = "androidx.core", name = "core-ktx", version = "1.17.0" }
                okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
                compose-bom = { group = "androidx.compose", name = "compose-bom", version = "2026.01.00" }

                [bundles]
                networking = ["okhttp"]

                [plugins]
                android-application = { id = "com.android.application", version.ref = "agp" }
                kotlin-android = { id = "org.jetbrains.kotlin.android", version.ref = "kotlin" }
                """,
            )
            cat = load_version_catalog(root)
            self.assertTrue(cat.present)
            self.assertEqual(cat.resolve_plugin_alias("android.application"), "com.android.application")
            self.assertEqual(cat.plugin_versions["com.android.application"], "9.4.1")
            self.assertEqual(cat.resolve_plugin_alias("kotlin.android"), "org.jetbrains.kotlin.android")
            lib = cat.resolve_library("androidx.core.ktx")
            self.assertEqual((lib.group, lib.artifact, lib.version), ("androidx.core", "core-ktx", "1.17.0"))
            self.assertEqual(cat.resolve_library("okhttp").coordinate, "com.squareup.okhttp3:okhttp:5.1.0")
            self.assertEqual(len(cat.resolve_bundle("networking")), 1)
            # dotted accessor for a dash-separated key resolves as well
            self.assertEqual(cat.resolve_library("compose.bom").artifact, "compose-bom")
            self.assertIsNone(cat.resolve_library("does.not.exist"))

    def test_upstream_github_sample_parses(self) -> None:
        model = parse_project_structure(UPSTREAM)
        self.assertEqual(model.name, "Kotlin Android Tempate")
        self.assertTrue(model.is_android_project)
        self.assertEqual(model.wrapper_version, "9.9.0")
        self.assertTrue(model.wrapper_pinned)
        self.assertEqual(model.agp_version, "9.5.1")
        self.assertEqual(model.kotlin_version, "2.4.21")
        self.assertEqual([m.path for m in model.app_modules], [":app"])
        app = model.app_modules[0]
        self.assertEqual(app.module_type, "app")
        self.assertEqual(app.namespace, "com.debk007.template")
        self.assertEqual(app.application_id, "com.debk007.template")
        self.assertEqual(app.version_code, 1)
        self.assertEqual(app.version_name, "1.0")
        self.assertEqual((app.min_sdk, app.target_sdk, app.compile_sdk), (24, 36, 37))
        self.assertFalse(app.release.minify)
        self.assertFalse(app.release.debuggable)
        self.assertFalse(app.release.uses_debug_signing)
        self.assertTrue(app.release.resolved)
        self.assertTrue(app.compose_enabled)
        self.assertEqual(len(app.dependencies), 25)
        chucker = [d for d in app.dependencies if "chucker" in d.raw.lower()]
        self.assertTrue(all(not d.shipped_in_release for d in chucker))
        retrofit = [d for d in app.dependencies if d.ga == "com.squareup.retrofit2:retrofit"][0]
        self.assertEqual(retrofit.version, "3.0.0")
        self.assertTrue(retrofit.shipped_in_release)
        self.assertFalse(any(d.is_dynamic_version for d in app.dependencies))
        self.assertEqual(app.app_id_candidates(), ["com.debk007.template"])
        self.assertEqual(app.version_code_candidates(), [1])

    def test_groovy_dsl_flavors_and_signing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write(root, "settings.gradle", 'rootProject.name = "GroovyApp"\ninclude(":app")\n')
            write(root, "gradle.properties", "org.gradle.jvmargs=-Xmx1g\n")
            write(root, "gradlew", "#!/bin/sh\n")
            write(root, "gradle/wrapper/gradle-wrapper.jar", "fake")
            write(
                root,
                "gradle/wrapper/gradle-wrapper.properties",
                "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.11.1-bin.zip\n",
            )
            write(
                root,
                "app/build.gradle",
                """
                apply plugin: 'com.android.application'

                android {
                    compileSdkVersion 34
                    defaultConfig {
                        applicationId "com.example.groovyapp"
                        minSdkVersion 24
                        targetSdkVersion 35
                        versionCode 12
                        versionName "2.4.1"
                    }
                    buildTypes {
                        release {
                            minifyEnabled true
                            shrinkResources true
                            debuggable false
                            signingConfig signingConfigs.release
                            proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'
                        }
                    }
                    signingConfigs {
                        release {
                            storeFile file("release.jks")
                        }
                    }
                    flavorDimensions "tier"
                    productFlavors {
                        free {
                            dimension "tier"
                            applicationIdSuffix ".free"
                            versionCode 100
                        }
                        paid {
                            dimension "tier"
                        }
                    }
                }

                dependencies {
                    implementation 'com.squareup.retrofit2:retrofit:2.11.0'
                    implementation "org.jetbrains.kotlin:kotlin-stdlib:$kotlin_version"
                    implementation 'com.example:dynamic:+'
                    debugImplementation 'com.example:debug-dynamic:1.+'
                    testImplementation 'junit:junit:4.13.2'
                }
                """,
            )
            model = parse_project_structure(root)
            self.assertEqual(model.name, "GroovyApp")
            self.assertTrue(model.wrapper_pinned)
            app = model.app_modules[0]
            self.assertEqual(app.compile_sdk, 34)
            self.assertEqual(app.application_id, "com.example.groovyapp")
            self.assertEqual(app.version_code, 12)
            self.assertEqual(app.version_name, "2.4.1")
            self.assertTrue(app.release.minify)
            self.assertTrue(app.release.shrink_resources)
            self.assertFalse(app.release.debuggable)
            self.assertFalse(app.release.uses_debug_signing)
            self.assertEqual(app.release.signing_config, "signingConfigs.release")
            self.assertEqual([f.name for f in app.flavors], ["free", "paid"])
            self.assertEqual(app.flavor_dimensions, ["tier"])
            self.assertEqual(app.signing_configs, ["release"])
            # Android applicationIdSuffix + flavor app IDs
            self.assertEqual(app.app_id_candidates(), ["com.example.groovyapp.free", "com.example.groovyapp"])
            self.assertEqual(app.version_code_candidates(), [100, 12])
            # dynamic/SNAPSHOT detection: only shipped release configs count
            dynamic = [(d.ga, d.configuration) for d in app.dependencies if d.is_dynamic_version and d.shipped_in_release]
            self.assertEqual(dynamic, [("com.example:dynamic", "implementation")])
            by_ga = {d.ga: d for d in app.dependencies}
            self.assertFalse(by_ga["com.example:debug-dynamic"].shipped_in_release)
            self.assertFalse(by_ga["com.example:debug-dynamic"].is_dynamic_version and by_ga["com.example:debug-dynamic"].shipped_in_release)
            self.assertTrue(by_ga["junit:junit"].resolved)

    def test_kotlin_dsl_create_named_variables_and_unresolved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write(
                root,
                "settings.gradle.kts",
                """
                rootProject.name = "KotlinDsl"
                include(":app")
                """,
            )
            write(root, "gradle.properties", "versionName=2.0.0\n")
            write(
                root,
                "gradle/libs.versions.toml",
                """
                [versions]
                agp = "9.4.1"
                [plugins]
                android-application = { id = "com.android.application", version.ref = "agp" }
                """,
            )
            write(
                root,
                "app/build.gradle.kts",
                """
                plugins {
                    alias(libs.plugins.android.application)
                }

                val computedCode = 5

                android {
                    namespace = "com.example.k"
                    compileSdk = 35
                    defaultConfig {
                        applicationId = "com.example.k"
                        minSdk = 23
                        targetSdk = 34
                        versionCode = computedCode
                        versionName = providers.gradleProperty("versionName").get()
                    }
                    buildTypes {
                        getByName("release") {
                            isMinifyEnabled = true
                        }
                    }
                    productFlavors {
                        create("demo") {
                            applicationId = "com.example.k.demo"
                            versionCode = 3
                            versionName = "3.0"
                            targetSdk = 34
                        }
                    }
                }

                dependencies {
                    implementation(libs.bundles.networking)
                }
                """,
            )
            model = parse_project_structure(root)
            app = model.app_modules[0]
            self.assertEqual(app.namespace, "com.example.k")
            self.assertEqual(app.application_id, "com.example.k")
            self.assertEqual(app.version_code, 5)
            self.assertEqual(app.version_name, "2.0.0")
            self.assertEqual(app.compile_sdk, 35)
            self.assertTrue(app.release.minify)
            self.assertTrue(app.release.resolved)
            self.assertEqual([f.name for f in app.flavors], ["demo"])
            self.assertEqual(app.app_id_candidates(), ["com.example.k.demo"])
            self.assertEqual(app.version_code_candidates(), [3])
            self.assertEqual(app.version_name_candidates(), ["3.0"])
            self.assertEqual(app.target_sdk_candidates(), [34])
            # missing catalog bundle resolves to nothing (no crash)
            self.assertEqual(len(app.dependencies), 0)

            # Unresolved dynamic expressions must stay UNRESOLVED rather than guess.
            write(
                root,
                "app/build.gradle.kts",
                """
                plugins { alias(libs.plugins.android.application) }
                android {
                    namespace = "com.example.k"
                    defaultConfig {
                        applicationId = "com.example.k"
                        minSdk = 23
                        targetSdk = 34
                        versionCode = (project.findProperty("vc") as String?)?.toInt() ?: 1
                        versionName = libs.versions.agp.get()
                    }
                }
                """,
            )
            model2 = parse_project_structure(root)
            app2 = model2.app_modules[0]
            self.assertEqual(app2.version_code, UNRESOLVED)
            self.assertEqual(app2.version_name, UNRESOLVED)

    def test_application_id_defaults_to_namespace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write(root, "settings.gradle.kts", 'include(":app")\n')
            write(
                root,
                "app/build.gradle.kts",
                """
                plugins { id("com.android.application") }
                android {
                    namespace = "com.example.nsdefault"
                    compileSdk = 36
                    defaultConfig {
                        minSdk = 24
                        targetSdk = 36
                        versionCode = 1
                        versionName = "1.0"
                    }
                }
                """,
            )
            app = parse_project_structure(root).app_modules[0]
            self.assertEqual(app.application_id, "com.example.nsdefault")
            self.assertEqual(app.app_id_candidates(), ["com.example.nsdefault"])

    def test_unpinned_wrapper_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write(root, "settings.gradle.kts", 'include(":app")\n')
            write(root, "app/build.gradle.kts", 'plugins { id("com.android.application") }\n')
            write(
                root,
                "gradle/wrapper/gradle-wrapper.properties",
                "distributionUrl=https\\://services.gradle.org/distributions/gradle-nightly-bin.zip\n",
            )
            model = parse_project_structure(root)
            self.assertFalse(model.wrapper_pinned)
            self.assertTrue(model.wrapper_issues)

    def test_no_project_markers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            model = parse_project_structure(Path(td))
            self.assertFalse(model.is_android_project)
            self.assertFalse(model.app_modules)


if __name__ == "__main__":
    unittest.main()
