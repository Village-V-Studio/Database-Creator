package com.villagev.studio.dbc.core;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.ZipParameters;
import net.lingala.zip4j.model.enums.AesKeyStrength;
import net.lingala.zip4j.model.enums.EncryptionMethod;
import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.SftpException;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;

public class BackupManager {
    private final DatabaseManager dbManager;
    private final File backupsDir = new File("backups");
    private final ConcurrentHashMap<String, Object> backupLocks = new ConcurrentHashMap<>();

    public BackupManager(DatabaseManager dbManager) {
        this.dbManager = dbManager;
        if (!backupsDir.exists()) {
            backupsDir.mkdirs();
        }
        SecurityUtils.secureDirectory(backupsDir.toPath());
    }

    public boolean isDatabaseRunning(String name) {
        return dbManager.isRunning(name);
    }

    public Instant getLatestBackupTime(String dbName) {
        if (!backupsDir.isDirectory()) {
            return null;
        }
        Pattern backupPattern = Pattern.compile(
                "^" + Pattern.quote(dbName) + "_\\d{4}-\\d{2}-\\d{2}_\\d{2}-\\d{2}-\\d{2}\\.zip$");
        File[] allBackups = backupsDir.listFiles((dir, filename) -> backupPattern.matcher(filename).matches());
        if (allBackups == null || allBackups.length == 0) {
            return null;
        }
        File newest = Arrays.stream(allBackups).max(Comparator.comparingLong(File::lastModified)).orElse(null);
        return newest != null ? Instant.ofEpochMilli(newest.lastModified()) : null;
    }

    private File findMysqldumpExe() {
        String ext = BinaryManager.isWindows() ? ".exe" : "";
        File binariesDir = dbManager.getBinariesDir();
        File binDir = new File(binariesDir, "bin");
        String[] candidates = { "mariadb-dump" + ext, "mysqldump" + ext };
        for (String name : candidates) {
            File f = new File(binDir, name);
            if (f.exists()) {
                return f;
            }
            f = new File(binariesDir, name);
            if (f.exists()) {
                return f;
            }
        }
        return null;
    }

    public boolean runBackup(String name, DatabaseConfig dbConfig, AppConfig appConfig, boolean force) {
        if (dbConfig == null) {
            return false;
        }
        if (!force && !dbConfig.isAutoBackup()) {
            System.out.println("Skipping backup for " + name + " (auto-backup is disabled).");
            return false;
        }
        Object lock = backupLocks.computeIfAbsent(name, k -> new Object());
        synchronized (lock) {
            if (!dbManager.isRunning(name)) {
                if (force) {
                    System.out.println(
                            "Database " + name + " is not running. Logical backup requires a running database.");
                }
                return false;
            }
            System.out.println("Starting backup for database: " + name);
            File mysqldumpExe = findMysqldumpExe();
            if (mysqldumpExe == null) {
                System.err.println("Could not find mariadb-dump/mysqldump in "
                        + dbManager.getBinariesDir().getAbsolutePath() + ". Cannot perform logical backup.");
                return false;
            }

            String dateStr = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd_HH-mm-ss"));
            File sqlDump = new File(backupsDir, name + "_" + dateStr + ".sql");
            File zipArchive = new File(backupsDir, name + "_" + dateStr + ".zip");
            DatabaseConfig activeCfg = dbManager.getActiveConfig(name);
            DatabaseConfig effectiveCfg = activeCfg != null ? activeCfg : dbConfig;
            DatabaseManager.ClientTarget target = dbManager.resolveInternalClientTarget(name, effectiveCfg, null);

            try {
                if (!sqlDump.exists()) {
                    sqlDump.createNewFile();
                }
                SecurityUtils.secureFile(sqlDump.toPath());

                Path myCnf = SecurityUtils.createSecureTempFile("dbc_dump_", ".cnf");
                try {
                    SecurityUtils.writeMyCnf(myCnf, effectiveCfg.getPassword(), target.sslCa(),
                            target.verifyServerCert());

                    List<String> cmd = new ArrayList<>();
                    cmd.add(mysqldumpExe.getAbsolutePath());
                    cmd.add("--defaults-file=" + myCnf.toAbsolutePath());
                    cmd.addAll(target.transportArgs());
                    cmd.add("--single-transaction");
                    cmd.add("--quick");
                    cmd.add("--routines");
                    cmd.add("--events");
                    cmd.add("--triggers");
                    cmd.add("-u");
                    cmd.add("root");
                    cmd.add(name);
                    ProcessBuilder pb = new ProcessBuilder(cmd);
                    BinaryManager.configureLibraryEnvironment(pb.environment(), dbManager.getBinariesDir());
                    pb.redirectOutput(sqlDump);
                    pb.redirectError(ProcessBuilder.Redirect.INHERIT);
                    Process process = pb.start();
                    boolean finished = process.waitFor(5, TimeUnit.MINUTES);
                    if (!finished) {
                        process.destroyForcibly();
                        throw new RuntimeException("mysqldump timed out after 5 minutes.");
                    }
                    if (process.exitValue() != 0) {
                        throw new RuntimeException("mysqldump failed with exit code " + process.exitValue());
                    }
                } finally {
                    Files.deleteIfExists(myCnf);
                }

                boolean hasPassword = appConfig.getPassword() != null && appConfig.getPassword().length > 0;
                try {
                    ZipParameters zipParameters = new ZipParameters();
                    if (hasPassword) {
                        zipParameters.setEncryptFiles(true);
                        zipParameters.setEncryptionMethod(EncryptionMethod.AES);
                        zipParameters.setAesKeyStrength(AesKeyStrength.KEY_STRENGTH_256);
                    }
                    try (ZipFile zipFile = hasPassword ? new ZipFile(zipArchive, appConfig.getPassword())
                            : new ZipFile(zipArchive)) {
                        zipFile.addFile(sqlDump, zipParameters);
                    }
                    SecurityUtils.secureFile(zipArchive.toPath());
                } catch (Exception zipEx) {
                    if (zipArchive.exists()) {
                        zipArchive.delete();
                    }
                    throw zipEx;
                }
                System.out.println("Successfully created " + (hasPassword ? "encrypted " : "") + "logical backup: "
                        + zipArchive.getName());
            } catch (Exception e) {
                System.err.println("Failed to create backup for " + name + ": " + e.getMessage());
                return false;
            } finally {
                if (sqlDump.exists()) {
                    sqlDump.delete();
                }
            }

            if (zipArchive.exists()) {
                rotateLocalBackups(name, dbConfig.getMaxLocalBackups());
                boolean gdriveOk = uploadToGoogleDrive(zipArchive, appConfig);
                boolean serverOk = uploadToServer(zipArchive, appConfig);
                return gdriveOk && serverOk;
            }
            return false;
        }
    }

    private void rotateLocalBackups(String dbName, int maxBackups) {
        if (maxBackups <= 0)
            return;
        Pattern backupPattern = Pattern.compile(
                "^" + Pattern.quote(dbName) + "_\\d{4}-\\d{2}-\\d{2}_\\d{2}-\\d{2}-\\d{2}\\.zip$");
        File[] allBackups = backupsDir.listFiles((dir, filename) -> backupPattern.matcher(filename).matches());
        if (allBackups == null || allBackups.length <= maxBackups)
            return;
        Arrays.sort(allBackups, Comparator.comparingLong(File::lastModified));
        int filesToDelete = allBackups.length - maxBackups;
        for (int i = 0; i < filesToDelete; i++) {
            if (allBackups[i].delete()) {
                System.out.println("Rotated (deleted) old backup: " + allBackups[i].getName());
            }
        }
    }

    public void backupAllActive(AppConfig appConfig, boolean force) {
        System.out.println("Running global backup process...");
        for (Map.Entry<String, DatabaseConfig> entry : appConfig.getDatabases().entrySet()) {
            if (dbManager.isRunning(entry.getKey())) {
                runBackup(entry.getKey(), entry.getValue(), appConfig, force);
            }
        }
    }

    private boolean uploadToGoogleDrive(File zipArchive, AppConfig appConfig) {
        if (!"google-drive".equalsIgnoreCase(appConfig.getBackupType())
                && !"gdrive".equalsIgnoreCase(appConfig.getBackupType())) {
            return true;
        }
        if (appConfig.getGoogleDrive().getDriveToken().isEmpty()
                || appConfig.getGoogleDrive().getClientId().isEmpty()) {
            System.out.println("Google Drive (Rclone) settings are incomplete. Skipping upload.");
            return false;
        }
        String rclonePath = appConfig.getGoogleDrive().getRclonePath();
        File rcloneFile = new File(rclonePath);
        boolean isNameValid = rcloneFile.getName().equals("rclone") || rcloneFile.getName().equals("rclone.exe");
        boolean isPathValid = rclonePath.equals("rclone") || rclonePath.equals("rclone.exe")
                || (rcloneFile.isAbsolute() && rcloneFile.exists());
        if (!isNameValid || !isPathValid) {
            System.err.println(
                    "Security Error: rclone path must be 'rclone', 'rclone.exe', or a valid absolute path. Upload aborted.");
            return false;
        }
        System.out.println("Uploading " + zipArchive.getName() + " to Google Drive...");
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    rclonePath, "copy", zipArchive.getAbsolutePath(),
                    "google-drive:" + appConfig.getGoogleDrive().getDriveFolder());
            Map<String, String> env = pb.environment();
            env.put("RCLONE_CONFIG_GOOGLE_DRIVE_TYPE", "drive");
            env.put("RCLONE_CONFIG_GOOGLE_DRIVE_CLIENT_ID", appConfig.getGoogleDrive().getClientId());
            env.put("RCLONE_CONFIG_GOOGLE_DRIVE_CLIENT_SECRET", appConfig.getGoogleDrive().getClientSecret());
            env.put("RCLONE_CONFIG_GOOGLE_DRIVE_TOKEN", appConfig.getGoogleDrive().getDriveToken());
            pb.inheritIO();
            Process process = pb.start();
            boolean finished = process.waitFor(10, TimeUnit.MINUTES);
            if (!finished) {
                process.destroyForcibly();
                throw new RuntimeException("Rclone upload timed out after 10 minutes.");
            }
            int exitCode = process.exitValue();
            if (exitCode == 0) {
                System.out.println("Successfully uploaded to Google Drive!");
                return true;
            }
            System.err.println("Rclone failed with exit code: " + exitCode);
            return false;
        } catch (Exception e) {
            System.err.println("Failed to upload to Google Drive: " + e.getMessage());
            return false;
        }
    }

    private boolean uploadToServer(File zipArchive, AppConfig appConfig) {
        if (!"server".equalsIgnoreCase(appConfig.getBackupType())) {
            return true;
        }
        if (appConfig.getServer().getIp().isEmpty() || appConfig.getServer().getUsername().isEmpty()) {
            System.out.println("Server settings (IP or Username) are incomplete. Skipping SFTP upload.");
            return false;
        }
        System.out.println("Uploading " + zipArchive.getName() + " to remote server via SFTP...");
        JSch jsch = new JSch();
        Session session = null;
        ChannelSftp sftpChannel = null;
        try {
            session = jsch.getSession(appConfig.getServer().getUsername(), appConfig.getServer().getIp(),
                    appConfig.getServer().getPort());
            java.nio.ByteBuffer byteBuffer = StandardCharsets.UTF_8
                    .encode(java.nio.CharBuffer.wrap(appConfig.getServer().getPassword()));
            byte[] passwordBytes = new byte[byteBuffer.remaining()];
            byteBuffer.get(passwordBytes);
            session.setPassword(passwordBytes);
            Arrays.fill(passwordBytes, (byte) 0);

            String knownHostsPath = System.getProperty("user.home") + File.separator + ".ssh" + File.separator
                    + "known_hosts";
            File knownHostsFile = new File(knownHostsPath);
            if (!knownHostsFile.exists()) {
                if (knownHostsFile.getParentFile() != null) {
                    knownHostsFile.getParentFile().mkdirs();
                }
                knownHostsFile.createNewFile();
            }
            jsch.setKnownHosts(knownHostsPath);

            System.out.println("Connecting to server " + appConfig.getServer().getIp() + "...");
            session.connect(10000);
            sftpChannel = (ChannelSftp) session.openChannel("sftp");
            sftpChannel.connect(10000);

            String remoteFolder = appConfig.getServer().getRemoteFolder().replace("\\", "/");
            if (!remoteFolder.endsWith("/")) {
                remoteFolder += "/";
            }
            createRemoteDirsRecursively(sftpChannel, remoteFolder);

            String remoteFilePath = remoteFolder + zipArchive.getName();
            sftpChannel.put(zipArchive.getAbsolutePath(), remoteFilePath);
            System.out.println("Successfully uploaded to remote server: " + remoteFilePath);
            return true;
        } catch (com.jcraft.jsch.JSchException e) {
            if (e.getMessage() != null && e.getMessage().contains("reject HostKey")) {
                int port = appConfig.getServer().getPort();
                String portFlag = port != 22 ? "-p " + port + " " : "";
                System.err.println("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
                System.err.println("[SECURITY] SFTP Connection Rejected: Unknown Host Key!");
                System.err.println("To prevent MITM attacks, you must manually trust the server.");
                System.err.println("Please run this command on your machine:");
                System.err.println("ssh-keyscan " + portFlag + appConfig.getServer().getIp() + " >> ~/.ssh/known_hosts");
                System.err.println("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
            } else {
                System.err.println("Failed to upload to remote server: " + e.getMessage());
            }
            return false;
        } catch (Exception e) {
            System.err.println("Failed to upload to remote server: " + e.getMessage());
            return false;
        } finally {
            if (sftpChannel != null) {
                sftpChannel.disconnect();
            }
            if (session != null) {
                session.disconnect();
            }
        }
    }

    private void createRemoteDirsRecursively(ChannelSftp sftp, String remotePath) throws SftpException {
        try {
            sftp.stat(remotePath);
            return;
        } catch (SftpException e) {
            if (e.id != ChannelSftp.SSH_FX_NO_SUCH_FILE) {
                throw e;
            }
        }

        String[] folders = remotePath.split("/");
        StringBuilder currentPath = new StringBuilder(remotePath.startsWith("/") ? "/" : "");
        for (String folder : folders) {
            if (folder.isEmpty())
                continue;
            currentPath.append(folder).append("/");
            String pathStr = currentPath.toString();
            try {
                sftp.stat(pathStr);
            } catch (SftpException e) {
                if (e.id == ChannelSftp.SSH_FX_NO_SUCH_FILE) {
                    System.out.println("Remote folder does not exist, creating: " + pathStr);
                    sftp.mkdir(pathStr);
                } else if (e.id != ChannelSftp.SSH_FX_PERMISSION_DENIED) {
                    throw e;
                }
            }
        }
    }
}
