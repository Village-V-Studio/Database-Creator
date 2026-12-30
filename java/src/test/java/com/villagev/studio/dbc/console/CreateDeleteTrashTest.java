package com.villagev.studio.dbc.console;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;
import com.villagev.studio.dbc.core.BackupManager;
import com.villagev.studio.dbc.core.BinaryManager;
import com.villagev.studio.dbc.core.DatabaseManager;
import com.villagev.studio.dbc.core.TrashManager;

public class CreateDeleteTrashTest {

    @Test
    void testTomlSectionRemovalPreservesCommentsAndHandlesMultilineStrings() {
        String original = """
                # Top level comment
                time-zone = "local"

                [server]
                ip = "10.0.0.1"

                [database."db123"] # inline comment
                ip = "127.0.0.1"
                port = 3307
                password = \"\"\"
                secret
                [database.keepme]
                end
                \"\"\"

                [database.keepme]
                ip = "127.0.0.1"
                port = 3308
                """;

        String updated = com.villagev.studio.dbc.config.Manager.removeDatabaseSectionFromToml(original, "db123");
        assertTrue(updated.contains("# Top level comment"));
        assertTrue(updated.contains("[server]"));
        assertFalse(updated.contains("[database.\"db123\"]"));
        assertTrue(updated.contains("[database.keepme]"));
        assertTrue(updated.contains("port = 3308"));
    }

    @Test
    void testTrashManagerMoveRetentionExpiryAndPermanentDelete(@TempDir Path tempDir) throws IOException {
        Path dbsDir = tempDir.resolve("databases");
        Path trashDir = tempDir.resolve("trash");
        TrashManager trashManager = new TrashManager(dbsDir, trashDir);

        // 1. Move to trash
        Path db1 = dbsDir.resolve("db1");
        Files.createDirectories(db1);
        Files.writeString(db1.resolve("ibdata1"), "table-data", StandardCharsets.UTF_8);

        DatabaseConfig db1Cfg = new DatabaseConfig();
        db1Cfg.setPort(3307);
        db1Cfg.setPassword("Sec\"ret\\1".toCharArray());

        TrashManager.DeleteResult res1 = trashManager.deleteDatabaseData("db1", db1Cfg, false);
        assertEquals(TrashManager.DeleteOutcome.MOVED_TO_TRASH, res1.outcome());
        assertNotNull(res1.trashPath());
        assertFalse(Files.exists(db1));
        assertTrue(Files.isRegularFile(res1.trashPath().resolve("ibdata1")));
        assertTrue(Files.isRegularFile(res1.trashPath().resolve(TrashManager.META_FILE_NAME)));
        Path cfgBackupPath = res1.trashPath().resolve(TrashManager.CONFIG_BACKUP_NAME);
        assertTrue(Files.isRegularFile(cfgBackupPath));
        String cfgBackupText = Files.readString(cfgBackupPath, StandardCharsets.UTF_8);
        assertTrue(cfgBackupText.contains("# Password omitted for security"));
        assertTrue(cfgBackupText.contains("password = \"\""));
        assertFalse(cfgBackupText.contains("Sec\\\"ret"));
        assertFalse(cfgBackupText.contains("ret\\\\1"));
        assertEquals(1, trashManager.countTrashItems());

        // 2. Cleanup after 6 days must keep the archived DB
        long now = Instant.now().getEpochSecond();
        int purgedEarly = trashManager.cleanupExpiredTrash(now + 6L * 86400L);
        assertEquals(0, purgedEarly);
        assertEquals(1, trashManager.countTrashItems());
        assertTrue(Files.exists(res1.trashPath()));

        // 3. Cleanup after 7 days + 10s must purge it permanently
        int purgedExpired = trashManager.cleanupExpiredTrash(now + 7L * 86400L + 10L);
        assertEquals(1, purgedExpired);
        assertEquals(0, trashManager.countTrashItems());
        assertFalse(Files.exists(res1.trashPath()));

        // 4. Permanent delete skips trash completely
        Path db2 = dbsDir.resolve("db2");
        Files.createDirectories(db2);
        Files.writeString(db2.resolve("ibdata1"), "bye", StandardCharsets.UTF_8);

        TrashManager.DeleteResult res2 = trashManager.deleteDatabaseData("db2", null, true);
        assertEquals(TrashManager.DeleteOutcome.PERMANENTLY_DELETED, res2.outcome());
        assertNull(res2.trashPath());
        assertFalse(Files.exists(db2));
        assertEquals(0, trashManager.countTrashItems());

        // 5. Same-second collision creates distinct suffixed entries (_1, _2...)
        for (int i = 0; i < 3; i++) {
            Path dup = dbsDir.resolve("dupdb");
            Files.createDirectories(dup);
            Files.writeString(dup.resolve("marker.txt"), "copy-" + i, StandardCharsets.UTF_8);
            TrashManager.DeleteResult dupRes = trashManager.deleteDatabaseData("dupdb", null, false);
            assertEquals(TrashManager.DeleteOutcome.MOVED_TO_TRASH, dupRes.outcome());
        }
        assertEquals(3, trashManager.countTrashItems());

        // 6. Reject path traversal
        assertThrows(IllegalArgumentException.class, () -> trashManager.deleteDatabaseData("../escape", null, true));
    }

    @Test
    void testInteractiveCreateAndDeleteCommandsInIsolatedWorkspace(@TempDir Path tempDir) throws Exception {
        String javaBin = Path.of(System.getProperty("java.home"), "bin",
                BinaryManager.isWindows() ? "java.exe" : "java").toString();
        String cp = System.getProperty("java.class.path");

        ProcessBuilder pb = new ProcessBuilder(
                javaBin,
                "-cp", cp,
                CliFlowRunner.class.getName(),
                tempDir.toAbsolutePath().toString());
        pb.directory(tempDir.toFile());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        byte[] output = p.getInputStream().readAllBytes();
        boolean finished = p.waitFor(60, TimeUnit.SECONDS);
        if (!finished) {
            p.destroyForcibly();
            fail("Interactive create/delete CLI runner timed out");
        }
        assertEquals(0, p.exitValue(),
                "CLI flow runner failed:\n" + new String(output, StandardCharsets.UTF_8));
    }

    public static class CliFlowRunner {
        public static void main(String[] args) throws Exception {
            Path workDir = Path.of(args[0]);
            com.villagev.studio.dbc.config.Manager configManager = new com.villagev.studio.dbc.config.Manager();
            configManager.loadConfig();

            // Create fake data dir for example DB so we can test trash vs permanent delete cleanly
            DatabaseManager dbManager = new DatabaseManager(configManager.getConfig());
            BackupManager backupManager = new BackupManager(dbManager);
            TrashManager trashManager = new TrashManager(workDir.resolve("databases"), workDir.resolve("trash"));
            Manager console = new Manager(configManager, dbManager, backupManager, trashManager);

            try {
                // 1. Create db123 with password mismatch first, then matching password, custom port, don't auto-start now
                Queue<String> lineInputs = new ArrayDeque<>(List.of(
                        "",          // Engine (default mariadb)
                        "127.0.0.1", // IP
                        "3306",      // Port conflict with 'example' -> should reprompt!
                        "3315",      // Valid port
                        "app_u",     // Username
                        "n",         // Auto-start
                        "y",         // Auto-backup
                        "12",        // Backup interval
                        "5",         // Max local backups
                        "n",         // Enable TLS 1.3? no
                        "n"          // Start now? no
                ));
                Queue<String> pwInputs = new ArrayDeque<>(List.of(
                        "PassA", "PassB",       // mismatch -> reprompt
                        "My\"Sec\\1", "My\"Sec\\1" // match!
                ));
                Manager.PromptIO createPrompt = new Manager.PromptIO() {
                    @Override
                    public String readLine(String prompt) {
                        return lineInputs.remove();
                    }

                    @Override
                    public String readPassword(String prompt) {
                        return pwInputs.remove();
                    }
                };
                console.processCommand("create db123", createPrompt);

                AppConfig afterCreate = configManager.getConfig();
                if (!afterCreate.getDatabases().containsKey("db123")) {
                    throw new AssertionError("db123 was not added to config");
                }
                DatabaseConfig created = afterCreate.getDatabases().get("db123");
                if (created.getPort() != 3315 || !"app_u".equals(created.getUsername())
                        || !java.util.Arrays.equals("My\"Sec\\1".toCharArray(), created.getPassword())
                        || !created.isAutoBackup() || created.getBackupInterval() != 12
                        || created.getMaxLocalBackups() != 5) {
                    throw new AssertionError("db123 config fields mismatch");
                }

                // 2. Delete db123 to 7-day trash
                Path db123Dir = workDir.resolve("databases").resolve("db123");
                Files.createDirectories(db123Dir);
                Files.writeString(db123Dir.resolve("dummy.ibd"), "data", StandardCharsets.UTF_8);

                Queue<String> trashInputs = new ArrayDeque<>(List.of("1", "y"));
                console.processCommand("delete db123", new Manager.PromptIO() {
                    @Override
                    public String readLine(String prompt) {
                        return trashInputs.remove();
                    }

                    @Override
                    public String readPassword(String prompt) {
                        return "";
                    }
                });
                if (configManager.getConfig().getDatabases().containsKey("db123")) {
                    throw new AssertionError("db123 still in config after delete");
                }
                if (Files.exists(db123Dir) || trashManager.countTrashItems() != 1) {
                    throw new AssertionError("db123 was not moved to trash/");
                }

                // 3. Delete example permanently via --force
                Path exampleDir = workDir.resolve("databases").resolve("example");
                Files.createDirectories(exampleDir);
                Files.writeString(exampleDir.resolve("dummy.ibd"), "data", StandardCharsets.UTF_8);

                Queue<String> forceInputs = new ArrayDeque<>(List.of("example"));
                console.processCommand("delete example --force", new Manager.PromptIO() {
                    @Override
                    public String readLine(String prompt) {
                        return forceInputs.remove();
                    }

                    @Override
                    public String readPassword(String prompt) {
                        return "";
                    }
                });
                if (configManager.getConfig().getDatabases().containsKey("example")) {
                    throw new AssertionError("example still in config after --force delete");
                }
                if (Files.exists(exampleDir) || trashManager.countTrashItems() != 1) {
                    throw new AssertionError("example was not permanently deleted without adding to trash/");
                }

                // 4. External broken config.toml must refuse create/delete without overwriting file
                Path cfgPath = workDir.resolve("config.toml");
                String savedValid = Files.readString(cfgPath, StandardCharsets.UTF_8);
                Files.writeString(cfgPath, "broken = \"unterminated\n", StandardCharsets.UTF_8);
                console.processCommand("create broken_test", createPrompt);
                console.processCommand("delete broken_test", createPrompt);
                if (!Files.readString(cfgPath, StandardCharsets.UTF_8).equals("broken = \"unterminated\n")) {
                    throw new AssertionError("Broken config.toml was unexpectedly overwritten!");
                }

                // 5. External valid edit on disk must not hide config diff in currentConfig before reload
                Files.writeString(cfgPath, savedValid + "\n[database.ext]\nport = 3390\n", StandardCharsets.UTF_8);
                Queue<String> addAfterExtLines = new ArrayDeque<>(List.of("", "127.0.0.1", "3391", "root", "n", "n", "n", "n"));
                Queue<String> addAfterExtPw = new ArrayDeque<>(List.of("pw", "pw"));
                console.processCommand("create db_after", new Manager.PromptIO() {
                    @Override
                    public String readLine(String prompt) {
                        return addAfterExtLines.remove();
                    }

                    @Override
                    public String readPassword(String prompt) {
                        return addAfterExtPw.remove();
                    }
                });
                if (!configManager.getConfig().getDatabases().containsKey("db_after")) {
                    throw new AssertionError("db_after missing from currentConfig");
                }
                if (configManager.getConfig().getDatabases().containsKey("ext")) {
                    throw new AssertionError("Unreloaded external DB 'ext' leaked into currentConfig before reload");
                }

                // 6. Interactive create with non-loopback IP + allowed-hosts + TLS 1.3 + mTLS + extra SAN, then tls status/init/rotate
                Queue<String> tlsCreateLines = new ArrayDeque<>(List.of(
                        "",
                        "10.0.0.2",
                        "10.0.0.1",
                        "3392",
                        "app_tls",
                        "n",
                        "n",
                        "y",
                        "y",
                        "IP:203.0.113.10,DNS:db.example.com",
                        "n"
                ));
                Queue<String> tlsCreatePw = new ArrayDeque<>(List.of("TlsPass!1", "TlsPass!1"));
                console.processCommand("create tlsdb", new Manager.PromptIO() {
                    @Override
                    public String readLine(String prompt) {
                        return tlsCreateLines.remove();
                    }

                    @Override
                    public String readPassword(String prompt) {
                        return tlsCreatePw.remove();
                    }
                });
                DatabaseConfig tlsCreated = configManager.getConfig().getDatabases().get("tlsdb");
                if (tlsCreated == null || !"10.0.0.2".equals(tlsCreated.getIp())
                        || !"10.0.0.1".equals(tlsCreated.getAllowedHosts())
                        || !tlsCreated.isSsl() || !tlsCreated.isRequireX509()
                        || !"IP:203.0.113.10,DNS:db.example.com".equals(tlsCreated.getSslSan())) {
                    throw new AssertionError("tlsdb TLS config fields mismatch");
                }
                if (!Files.isRegularFile(workDir.resolve("certs/ca.pem"))
                        || !Files.isRegularFile(workDir.resolve("certs/client/client-cert.pem"))
                        || !Files.isRegularFile(workDir.resolve("certs/client/client-key.pem"))) {
                    throw new AssertionError("Expected shared CA and client certs to be generated");
                }
                console.processCommand("tls tlsdb status", createPrompt);
                console.processCommand("tls db_after init", createPrompt);
                DatabaseConfig afterInit = configManager.getConfig().getDatabases().get("db_after");
                if (afterInit == null || !afterInit.isSsl()) {
                    throw new AssertionError("tls db_after init did not enable ssl in config");
                }
                String caBeforeRotate = Files.readString(workDir.resolve("certs/ca.pem"), StandardCharsets.UTF_8);
                console.processCommand("tls tlsdb rotate --per-db-client", createPrompt);
                String caAfterRotate = Files.readString(workDir.resolve("certs/ca.pem"), StandardCharsets.UTF_8);
                if (!caBeforeRotate.equals(caAfterRotate)) {
                    throw new AssertionError("Root CA changed unexpectedly during rotate");
                }
                if (!Files.isRegularFile(workDir.resolve("databases/tlsdb/certs/client-cert.pem"))) {
                    throw new AssertionError("Per-DB client cert was not created by --per-db-client");
                }

                // 6b. Interactive create for valkey (skips allowed-hosts prompt, defaults port 6379 & user default)
                Queue<String> valkeyLines = new ArrayDeque<>(List.of(
                        "valkey",
                        "10.0.0.3",
                        "",
                        "",
                        "n",
                        "n",
                        "n",
                        "n"
                ));
                Queue<String> valkeyPw = new ArrayDeque<>(List.of("VkPass!2026", "VkPass!2026"));
                console.processCommand("create cache_vk", new Manager.PromptIO() {
                    @Override
                    public String readLine(String prompt) {
                        return valkeyLines.remove();
                    }

                    @Override
                    public String readPassword(String prompt) {
                        return valkeyPw.remove();
                    }
                });
                DatabaseConfig vkCfg = configManager.getConfig().getDatabases().get("cache_vk");
                if (vkCfg == null || !"valkey".equals(vkCfg.getEngine()) || vkCfg.getPort() != 6379
                        || !"default".equals(vkCfg.getUsername())) {
                    throw new AssertionError("valkey create config mismatch");
                }
                console.processCommand("status", createPrompt);

                // 7. tls init preserves unreloaded disk edits; tls supports comma+space targets;
                //    targeted reload preserves un-reloaded DB diffs; stopped auto-start DB stays stopped
                String beforeTlsInitEdit = Files.readString(cfgPath, StandardCharsets.UTF_8);
                String editedForInit = beforeTlsInitEdit + "\n[database.r1]\n"
                        + "ip = \"127.0.0.1\"\nport = 3395\nusername = \"u1\"\npassword = \"p1\"\nauto-start = false\n"
                        + "\n[database.r2]\n"
                        + "ip = \"127.0.0.1\"\nport = 3396\nusername = \"u2\"\npassword = \"p2\"\nauto-start = false\n";
                Files.writeString(cfgPath, editedForInit, StandardCharsets.UTF_8);
                console.processCommand("reload", createPrompt);

                String editedDisk = editedForInit.replace("password = \"p1\"", "password = \"disk_pw\"")
                        + "\n[database.r3]\n"
                        + "ip = \"127.0.0.1\"\nport = 3397\nusername = \"u3\"\npassword = \"p3\"\nauto-start = false\n";
                Files.writeString(cfgPath, editedDisk, StandardCharsets.UTF_8);
                console.processCommand("tls r1 init", createPrompt);
                AppConfig diskAfterInit = configManager.peekDiskConfig();
                DatabaseConfig r1Disk = diskAfterInit.getDatabases().get("r1");
                if (r1Disk == null || !r1Disk.isSsl() || !"disk_pw".equals(new String(r1Disk.getPassword()))) {
                    throw new AssertionError("tls r1 init did not preserve unreloaded disk password edit");
                }
                console.processCommand("tls r1, r2 status", createPrompt);

                // Remove r2 from disk and run targeted reload r1: r2 must remain in currentConfig until global reload
                String removedR2 = com.villagev.studio.dbc.config.Manager.removeDatabaseSectionFromToml(
                        Files.readString(cfgPath, StandardCharsets.UTF_8), "r2");
                Files.writeString(cfgPath, removedR2, StandardCharsets.UTF_8);
                console.processCommand("reload r1", createPrompt);
                if (!configManager.getConfig().getDatabases().containsKey("r2")) {
                    throw new AssertionError("Targeted reload r1 prematurely dropped unreloaded DB r2");
                }
                if (configManager.getConfig().getDatabases().containsKey("r3")) {
                    throw new AssertionError("Targeted reload r1 prematurely leaked unreloaded DB r3");
                }
                if (!"disk_pw".equals(new String(configManager.getConfig().getDatabases().get("r1").getPassword()))) {
                    throw new AssertionError("Targeted reload r1 did not update r1 in memory");
                }
                console.processCommand("reload", createPrompt);
                if (configManager.getConfig().getDatabases().containsKey("r2")) {
                    throw new AssertionError("Global reload did not remove r2");
                }
                if (!configManager.getConfig().getDatabases().containsKey("r3")) {
                    throw new AssertionError("Global reload did not load r3");
                }
            } finally {
                dbManager.stopAll();
            }
        }
    }
}
