package dev.caffra.burpmcp.util;

import burp.api.montoya.logging.Logging;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Set;

import static java.nio.file.StandardOpenOption.CREATE_NEW;
import static java.nio.file.StandardOpenOption.WRITE;

/**
 * Loads or creates the bearer token Burp-MCP uses to authenticate /mcp calls.
 *
 * A single token file at $HOME/.burp-mcp/mcp.token,
 * 0600 where the OS supports it, generated with 32 bytes of {@link SecureRandom}
 * and encoded url-safe.
 */
public final class TokenStore {

    private TokenStore() {}

    public static Path home() {
        String override = System.getenv("BURP_MCP_HOME");
        if (override != null && !override.isBlank()) {
            return Path.of(override);
        }
        return Path.of(System.getProperty("user.home"), ".burp-mcp");
    }

    public static Path tokenFile(Path home) {
        return home.resolve("mcp.token");
    }

    public static String loadOrCreate(Path home, Logging log) {
        try {
            Files.createDirectories(home);
            Path file = tokenFile(home);
            if (Files.isSymbolicLink(file)) {
                throw new IllegalStateException("Token file is a symlink: " + file);
            }
            if (Files.exists(file)) {
                String existing = Files.readString(file).trim();
                if (existing.length() >= 32) {
                    restrictPermissions(file);
                    return existing;
                }
                log.logToError("[Burp-MCP] existing token invalid, regenerating");
                Files.delete(file);
            }
            String token = generate();
            Files.writeString(file, token, CREATE_NEW, WRITE);
            restrictPermissions(file);
            return token;
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Could not load/create token: " + e, e);
        }
    }

    public static String generate() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** 0600 on POSIX, no-op on Windows (profile ACL applies). Exposed so
     *  sibling stores (keystore, keystore-password) can use the same policy. */
    public static void restrictPermissions(Path file) {
        try {
            Files.setPosixFilePermissions(file, Set.of(
                    java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                    java.nio.file.attribute.PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException | java.io.IOException ignored) {
            // Windows / non-POSIX FS: inherits the user profile ACL, which is
            // already restricted to the Burp user. Nothing to do here.
        }
    }
}
