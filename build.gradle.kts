plugins {
    java
}

group = "io.activescan"
version = "1.0.2"

repositories {
    mavenCentral()
}

dependencies {
    // Burp provides the Montoya API at runtime.
    compileOnly("net.portswigger.burp.extensions:montoya-api:2026.7")
    implementation("com.google.code.gson:gson:2.15.0")

    testImplementation("net.portswigger.burp.extensions:montoya-api:2026.7")
    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.release = 21
}

tasks.test {
    useJUnitPlatform()
}

// Fat jar: bundle Gson so the extension is a single file to load in Burp.
tasks.jar {
    archiveBaseName = "jwt-session-keeper"
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(configurations.runtimeClasspath.get().map { if (it.isDirectory) it else zipTree(it) }) {
        exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/versions/**/module-info.class", "module-info.class")
    }
}
