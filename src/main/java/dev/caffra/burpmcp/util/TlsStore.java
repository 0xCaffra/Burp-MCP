package dev.caffra.burpmcp.util;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static java.nio.file.StandardOpenOption.CREATE_NEW;
import static java.nio.file.StandardOpenOption.WRITE;

/**
 * Generates and loads the self-signed TLS keystore Burp-MCP uses when
 * {@code tls: true} in the config.
 *
 * <p>Keystore is PKCS#12 at {@code $HOME/.burp-mcp/server.p12}. A random
 * 24-byte base64 password is generated once and persisted at
 * {@code server.p12.pass} (0600). Both files regenerate together via
 * {@link #regenerate(Path, String, BurpMcpLogger)}.
 *
 * <p>We shell out to the JDK's own {@code keytool} to generate the
 * key-pair and self-signed certificate. {@code keytool} ships with every
 * JDK, which lets Burp-MCP stay dependency-free (no BouncyCastle) and
 * avoids any dependence on {@code sun.security.*} internals.
 *
 * <p>Subject Alternative Names cover {@code DNS:localhost},
 * {@code IP:127.0.0.1}, and every local non-loopback IPv4 address, so the
 * cert validates whether the client talks to loopback or to a LAN IP.
 */
public final class TlsStore {

    public static final String ALIAS = "burp-mcp";
    private static final String KEYSTORE_FILENAME = "server.p12";
    private static final String PASSWORD_FILENAME = "server.p12.pass";
    private static final int VALIDITY_DAYS = 1825; // ~5 years

    private TlsStore() {}

    public static Path keystoreFile(Path home) { return home.resolve(KEYSTORE_FILENAME); }
    public static Path passwordFile(Path home) { return home.resolve(PASSWORD_FILENAME); }

    /** Load the keystore password, generating one on first call. */
    public static String loadOrCreatePassword(Path home) throws IOException {
        Files.createDirectories(home);
        Path f = passwordFile(home);
        if (Files.exists(f)) {
            return Files.readString(f).trim();
        }
        byte[] bytes = new byte[24];
        new SecureRandom().nextBytes(bytes);
        String pass = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        Files.writeString(f, pass, CREATE_NEW, WRITE);
        TokenStore.restrictPermissions(f);
        return pass;
    }

    /** True iff a keystore file already exists. */
    public static boolean exists(Path home) {
        return Files.exists(keystoreFile(home));
    }

    /** Generate a fresh keystore, replacing any existing one. */
    public static void regenerate(Path home, String password, BurpMcpLogger log) throws IOException {
        Files.createDirectories(home);
        Path p12 = keystoreFile(home);
        Files.deleteIfExists(p12);

        Path keytool = findKeytool();
        if (keytool == null) {
            throw new IOException("keytool not found under java.home="
                    + System.getProperty("java.home") + "; cannot generate TLS keystore");
        }

        List<String> sans = new ArrayList<>();
        sans.add("DNS:localhost");
        sans.add("IP:127.0.0.1");
        for (String ip : localInet4Addresses()) {
            sans.add("IP:" + ip);
        }
        String san = "SAN=" + String.join(",", sans);

        List<String> cmd = List.of(
                keytool.toString(),
                "-genkeypair",
                "-alias", ALIAS,
                "-keyalg", "RSA", "-keysize", "2048",
                "-sigalg", "SHA256withRSA",
                "-validity", String.valueOf(VALIDITY_DAYS),
                "-dname", "CN=localhost,OU=Burp-MCP,O=Burp-MCP,C=XX",
                "-ext", san,
                "-storetype", "PKCS12",
                "-keystore", p12.toString(),
                "-storepass", password,
                "-keypass", password);

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process proc = pb.start();
        byte[] output;
        try {
            output = proc.getInputStream().readAllBytes();
            boolean done = proc.waitFor(30, TimeUnit.SECONDS);
            if (!done) {
                proc.destroyForcibly();
                throw new IOException("keytool timed out after 30s");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("keytool interrupted", e);
        }
        if (proc.exitValue() != 0) {
            throw new IOException("keytool failed (exit=" + proc.exitValue() + "): "
                    + new String(output));
        }

        TokenStore.restrictPermissions(p12);
        log.info("[tls] generated keystore at " + p12 + " (SAN=" + String.join(",", sans) + ")");
        try {
            log.info("[tls] certificate SHA-256 fingerprint: " + fingerprint(home, password));
        } catch (Exception e) {
            log.warn("[tls] could not compute fingerprint: " + e);
        }
    }

    /** SHA-256 fingerprint of the server certificate, colon-separated hex. */
    public static String fingerprint(Path home, String password) throws Exception {
        KeyStore ks = loadKeyStore(home, password);
        Certificate cert = ks.getCertificate(ALIAS);
        if (cert == null) throw new IllegalStateException("alias '" + ALIAS + "' missing from keystore");
        byte[] sha256 = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
        StringBuilder sb = new StringBuilder(sha256.length * 3);
        for (int i = 0; i < sha256.length; i++) {
            if (i > 0) sb.append(':');
            sb.append(String.format("%02X", sha256[i]));
        }
        return sb.toString();
    }

    /** Build an {@link SSLContext} backed by this keystore. */
    public static SSLContext sslContext(Path home, String password) throws Exception {
        KeyStore ks = loadKeyStore(home, password);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, password.toCharArray());
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, new SecureRandom());
        return ctx;
    }

    // --- internals ----------------------------------------------------------

    private static KeyStore loadKeyStore(Path home, String password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystoreFile(home))) {
            ks.load(in, password.toCharArray());
        }
        return ks;
    }

    private static Path findKeytool() {
        String javaHome = System.getProperty("java.home");
        if (javaHome == null || javaHome.isBlank()) return null;
        Path bin = Paths.get(javaHome, "bin");
        Path unix = bin.resolve("keytool");
        if (Files.isExecutable(unix)) return unix;
        Path win = bin.resolve("keytool.exe");
        if (Files.isExecutable(win)) return win;
        return null;
    }

    private static List<String> localInet4Addresses() {
        List<String> out = new ArrayList<>();
        try {
            for (NetworkInterface nic : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!nic.isUp() || nic.isLoopback()) continue;
                for (InetAddress addr : Collections.list(nic.getInetAddresses())) {
                    if (addr instanceof Inet4Address
                            && !addr.isLoopbackAddress()
                            && !addr.isLinkLocalAddress()) {
                        out.add(addr.getHostAddress());
                    }
                }
            }
        } catch (Exception ignored) {}
        return out;
    }
}
