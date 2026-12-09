plugins {
    java
    id("com.gradleup.shadow") version "8.3.5"
}

group = "dev.caffra"
version = "1.0.0"

repositories {
    mavenCentral()
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(17)
    }
}

// Force UTF-8 for compilation so string literals keep their encoding across
// platforms (Windows javac otherwise defaults to the system codepage).
tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
}

dependencies {
    // Burp provides the Montoya API at runtime; do not bundle it.
    compileOnly("net.portswigger.burp.extensions:montoya-api:2026.7")

    // Only runtime dep that must be bundled.
    implementation("com.google.code.gson:gson:2.11.0")
}

tasks.jar {
    manifest {
        attributes["Implementation-Title"] = "Burp-MCP"
        attributes["Implementation-Version"] = project.version
    }
}

tasks.shadowJar {
    archiveBaseName.set("burp-mcp")
    archiveClassifier.set("")
    archiveVersion.set(project.version.toString())
    mergeServiceFiles()

    // Shade gson so the extension never clashes with anything Burp already loads.
    relocate("com.google.gson", "dev.caffra.burpmcp.shaded.gson")
}

tasks.build {
    dependsOn(tasks.shadowJar)
}

tasks.register("printJar") {
    doLast {
        println(tasks.shadowJar.get().archiveFile.get().asFile.absolutePath)
    }
}
