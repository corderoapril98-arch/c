package com.rolix.auth;

import io.papermc.paper.dialog.Dialog;
import io.papermc.paper.event.player.AsyncChatEvent;
import io.papermc.paper.registry.data.dialog.ActionButton;
import io.papermc.paper.registry.data.dialog.DialogBase;
import io.papermc.paper.registry.data.dialog.action.DialogAction;
import io.papermc.paper.registry.data.dialog.body.DialogBody;
import io.papermc.paper.registry.data.dialog.input.DialogInput;
import io.papermc.paper.registry.data.dialog.type.DialogType;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickCallback;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextColor;
import net.kyori.adventure.text.format.TextDecoration;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.entity.EntityTargetLivingEntityEvent;
import org.bukkit.event.entity.FoodLevelChangeEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEntityEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitTask;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public class RolixAuth extends JavaPlugin implements Listener, CommandExecutor, TabCompleter {

    // ---------- Settings ----------
    private static final String SERVER_NAME = "ROLIX SMP";
    private static final int MIN_PASSWORD_LENGTH = 6;
    private static final int MAX_PASSWORD_LENGTH = 64;
    private static final int MAX_ATTEMPTS = 3;
    private static final int TIMEOUT_SECONDS = 120;
    private static final int HASH_ITERATIONS = 120_000;
    private static final TextColor BLUE = TextColor.color(0x3D9BFF);
    private static final Set<String> ALLOWED_COMMANDS = new HashSet<>(Arrays.asList("login", "l", "register", "reg"));

    private File dataFile;
    private YamlConfiguration data;
    private final SecureRandom random = new SecureRandom();

    private final Set<UUID> authenticated = new HashSet<>();
    private final Map<UUID, Integer> attempts = new HashMap<>();
    private final Map<UUID, BukkitTask> timeouts = new HashMap<>();

    // ---------- Enable ----------
    @Override
    public void onEnable() {
        getDataFolder().mkdirs();
        dataFile = new File(getDataFolder(), "data.yml");
        data = YamlConfiguration.loadConfiguration(dataFile);

        getServer().getPluginManager().registerEvents(this, this);
        for (String name : new String[]{"login", "register", "changepassword", "rauth"}) {
            if (getCommand(name) != null) {
                getCommand(name).setExecutor(this);
                getCommand(name).setTabCompleter(this);
            }
        }

        // Chat reminder for players who have not logged in yet (also helps clients without dialog support)
        Bukkit.getScheduler().runTaskTimer(this, () -> {
            for (Player p : Bukkit.getOnlinePlayers()) {
                if (isLocked(p)) {
                    p.sendMessage(Component.text(isRegistered(p)
                            ? "Please log in with the login screen or /login <password>"
                            : "Please create an account with the screen or /register <password> <password>",
                            NamedTextColor.YELLOW));
                }
            }
        }, 300L, 300L);

        // Players already online (after a reload) must authenticate too
        for (Player p : Bukkit.getOnlinePlayers()) {
            startAuth(p);
        }
    }

    // ---------- Data ----------
    private String path(UUID id, String key) {
        return "players." + id + "." + key;
    }

    private boolean isRegistered(Player p) {
        return data.getString(path(p.getUniqueId(), "hash")) != null;
    }

    private void saveData() {
        try {
            data.save(dataFile);
        } catch (IOException ex) {
            getLogger().severe("Could not save data.yml: " + ex.getMessage());
        }
    }

    // ---------- Hashing (PBKDF2) ----------
    private String hash(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, HASH_ITERATIONS, 256);
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] result = factory.generateSecret(spec).getEncoded();
            spec.clearPassword();
            return Base64.getEncoder().encodeToString(result);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not hash password", ex);
        }
    }

    private boolean verify(String password, String saltB64, String expectedHash) {
        byte[] salt = Base64.getDecoder().decode(saltB64);
        byte[] actual = hash(password, salt).getBytes();
        byte[] expected = expectedHash.getBytes();
        return MessageDigest.isEqual(actual, expected);
    }

    // ---------- Auth state ----------
    private boolean isLocked(Player p) {
        return !authenticated.contains(p.getUniqueId());
    }

    private void startAuth(Player p) {
        UUID id = p.getUniqueId();
        authenticated.remove(id);
        attempts.remove(id);
        BukkitTask old = timeouts.remove(id);
        if (old != null) old.cancel();

        timeouts.put(id, Bukkit.getScheduler().runTaskLater(this, () -> {
            if (p.isOnline() && isLocked(p)) {
                p.kick(Component.text("Login timed out. Please rejoin and log in.", NamedTextColor.RED));
            }
        }, 20L * TIMEOUT_SECONDS));

        Bukkit.getScheduler().runTaskLater(this, () -> {
            if (p.isOnline() && isLocked(p)) showAuthDialog(p, null);
        }, 10L);
    }

    private void authenticate(Player p) {
        UUID id = p.getUniqueId();
        authenticated.add(id);
        attempts.remove(id);
        BukkitTask t = timeouts.remove(id);
        if (t != null) t.cancel();
        p.closeDialog();
        p.sendMessage(Component.text("You are now logged in. Welcome to " + SERVER_NAME + "!", NamedTextColor.GREEN));
    }

    // ---------- Dialogs ----------
    private void showAuthDialog(Player p, String error) {
        p.showDialog(buildDialog(!isRegistered(p), error));
    }

    private ClickCallback.Options options() {
        return ClickCallback.Options.builder()
                .uses(1)
                .lifetime(ClickCallback.DEFAULT_LIFETIME)
                .build();
    }

    private Dialog buildDialog(boolean register, String error) {
        List<DialogBody> body = new ArrayList<>();
        body.add(DialogBody.plainMessage(Component.text(SERVER_NAME + " AUTHENTICATE", BLUE, TextDecoration.BOLD), 400));
        body.add(DialogBody.plainMessage(Component.text("NETWORK SECURITY", NamedTextColor.GRAY), 400));

        Component instructions;
        if (register) {
            instructions = Component.text("Create a ")
                    .append(Component.text("Password", BLUE))
                    .append(Component.text(" to log in to the server."))
                    .append(Component.newline())
                    .append(Component.text("Please fill in the fields below to continue."));
        } else {
            instructions = Component.text("Enter your ")
                    .append(Component.text("Password", BLUE, TextDecoration.UNDERLINED))
                    .append(Component.text(" to log in to the server."))
                    .append(Component.newline())
                    .append(Component.text("Never share your password to anyone, even staff."));
        }
        body.add(DialogBody.plainMessage(instructions, 400));
        if (error != null) {
            body.add(DialogBody.plainMessage(Component.text(error, NamedTextColor.RED), 400));
        }

        List<DialogInput> inputs = new ArrayList<>();
        inputs.add(DialogInput.text("password", Component.text("Password")).width(400).maxLength(MAX_PASSWORD_LENGTH).build());
        if (register) {
            inputs.add(DialogInput.text("confirmation", Component.text("Confirmation")).width(400).maxLength(MAX_PASSWORD_LENGTH).build());
        }

        ActionButton mainButton = ActionButton.create(
                Component.text(register ? "Create Account" : "Log In"),
                Component.text(register ? "Click to create your account." : "Click to log in."),
                300,
                DialogAction.customClick((view, audience) -> {
                    if (!(audience instanceof Player player)) return;
                    String pw = view.getText("password");
                    if (pw == null) pw = "";
                    if (register) {
                        String confirm = view.getText("confirmation");
                        if (confirm == null) confirm = "";
                        handleRegister(player, pw, confirm, true);
                    } else {
                        handleLogin(player, pw, true);
                    }
                }, options()));

        ActionButton logoutButton = ActionButton.create(
                Component.text("Logout"),
                Component.text("Leave the server."),
                200,
                DialogAction.customClick((view, audience) -> {
                    if (!(audience instanceof Player player)) return;
                    player.kick(Component.text("You have been logged out.", NamedTextColor.YELLOW));
                }, options()));

        return Dialog.create(builder -> builder.empty()
                .base(DialogBase.builder(Component.text(SERVER_NAME, BLUE, TextDecoration.BOLD))
                        .canCloseWithEscape(false)
                        .afterAction(DialogBase.DialogAfterAction.NONE)
                        .body(body)
                        .inputs(inputs)
                        .build())
                .type(DialogType.multiAction(List.of(mainButton), logoutButton, 1)));
    }

    // ---------- Login / Register logic ----------
    private void fail(Player p, String message, boolean viaDialog) {
        p.sendMessage(Component.text(message, NamedTextColor.RED));
        if (viaDialog) showAuthDialog(p, message);
    }

    private void handleLogin(Player p, String password, boolean viaDialog) {
        UUID id = p.getUniqueId();
        if (!isLocked(p)) return;

        final String storedHash = data.getString(path(id, "hash"));
        final String storedSalt = data.getString(path(id, "salt"));
        if (storedHash == null || storedSalt == null) {
            fail(p, "You are not registered yet. Create an account first.", viaDialog);
            return;
        }
        if (password.isEmpty()) {
            fail(p, "Please enter your password.", viaDialog);
            return;
        }

        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            boolean ok = verify(password, storedSalt, storedHash);
            Bukkit.getScheduler().runTask(this, () -> finishLogin(p, ok, viaDialog));
        });
    }

    private void finishLogin(Player p, boolean ok, boolean viaDialog) {
        if (!p.isOnline() || !isLocked(p)) return;
        UUID id = p.getUniqueId();
        if (ok) {
            authenticate(p);
            return;
        }
        int used = attempts.merge(id, 1, Integer::sum);
        if (used >= MAX_ATTEMPTS) {
            p.kick(Component.text("Too many failed login attempts.", NamedTextColor.RED));
            return;
        }
        fail(p, "Wrong password! Attempts left: " + (MAX_ATTEMPTS - used), viaDialog);
    }

    private String validatePassword(Player p, String password, String confirm) {
        if (password.isEmpty()) return "Please enter a password.";
        if (password.length() < MIN_PASSWORD_LENGTH) return "Password must be at least " + MIN_PASSWORD_LENGTH + " characters.";
        if (password.length() > MAX_PASSWORD_LENGTH) return "Password is too long.";
        if (password.equalsIgnoreCase(p.getName())) return "Password cannot be your username.";
        if (confirm != null && !password.equals(confirm)) return "Passwords do not match.";
        return null;
    }

    private void handleRegister(Player p, String password, String confirm, boolean viaDialog) {
        if (!isLocked(p)) return;
        if (isRegistered(p)) {
            fail(p, "You are already registered. Please log in.", viaDialog);
            return;
        }
        String error = validatePassword(p, password, confirm);
        if (error != null) {
            fail(p, error, viaDialog);
            return;
        }

        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            byte[] salt = new byte[16];
            random.nextBytes(salt);
            String hashed = hash(password, salt);
            String saltB64 = Base64.getEncoder().encodeToString(salt);
            Bukkit.getScheduler().runTask(this, () -> {
                if (!p.isOnline() || !isLocked(p)) return;
                UUID id = p.getUniqueId();
                data.set(path(id, "name"), p.getName());
                data.set(path(id, "salt"), saltB64);
                data.set(path(id, "hash"), hashed);
                data.set(path(id, "registered"), System.currentTimeMillis());
                saveData();
                authenticate(p);
            });
        });
    }

    // ---------- Commands ----------
    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        String name = cmd.getName().toLowerCase();

        if (name.equals("rauth")) {
            return adminCommand(sender, args);
        }

        if (!(sender instanceof Player)) {
            sender.sendMessage("This command can only be used by players.");
            return true;
        }
        Player p = (Player) sender;

        if (name.equals("login")) {
            if (!isLocked(p)) {
                p.sendMessage(Component.text("You are already logged in.", NamedTextColor.YELLOW));
                return true;
            }
            if (args.length < 1) {
                p.sendMessage(Component.text("Usage: /login <password>", NamedTextColor.RED));
                return true;
            }
            handleLogin(p, args[0], false);
            return true;
        }

        if (name.equals("register")) {
            if (!isLocked(p)) {
                p.sendMessage(Component.text("You are already logged in.", NamedTextColor.YELLOW));
                return true;
            }
            if (args.length < 2) {
                p.sendMessage(Component.text("Usage: /register <password> <confirmPassword>", NamedTextColor.RED));
                return true;
            }
            handleRegister(p, args[0], args[1], false);
            return true;
        }

        if (name.equals("changepassword")) {
            if (isLocked(p)) {
                p.sendMessage(Component.text("Please log in first.", NamedTextColor.RED));
                return true;
            }
            if (args.length < 2) {
                p.sendMessage(Component.text("Usage: /changepassword <oldPassword> <newPassword>", NamedTextColor.RED));
                return true;
            }
            UUID id = p.getUniqueId();
            String storedHash = data.getString(path(id, "hash"));
            String storedSalt = data.getString(path(id, "salt"));
            if (storedHash == null || storedSalt == null || !verify(args[0], storedSalt, storedHash)) {
                p.sendMessage(Component.text("Your old password is wrong.", NamedTextColor.RED));
                return true;
            }
            String error = validatePassword(p, args[1], null);
            if (error != null) {
                p.sendMessage(Component.text(error, NamedTextColor.RED));
                return true;
            }
            byte[] salt = new byte[16];
            random.nextBytes(salt);
            data.set(path(id, "salt"), Base64.getEncoder().encodeToString(salt));
            data.set(path(id, "hash"), hash(args[1], salt));
            saveData();
            p.sendMessage(Component.text("Your password has been changed.", NamedTextColor.GREEN));
            return true;
        }

        return false;
    }

    private boolean adminCommand(CommandSender sender, String[] args) {
        if (!sender.hasPermission("rolixauth.admin")) {
            sender.sendMessage("You do not have permission.");
            return true;
        }
        if (args.length >= 1 && args[0].equalsIgnoreCase("reload")) {
            data = YamlConfiguration.loadConfiguration(dataFile);
            sender.sendMessage("RolixAuth data reloaded.");
            return true;
        }
        if (args.length >= 2 && args[0].equalsIgnoreCase("unregister")) {
            OfflinePlayer target = Bukkit.getOfflinePlayer(args[1]);
            UUID id = target.getUniqueId();
            if (data.getString(path(id, "hash")) == null) {
                sender.sendMessage("That player is not registered.");
                return true;
            }
            data.set("players." + id, null);
            saveData();
            Player online = Bukkit.getPlayer(id);
            if (online != null) startAuth(online);
            sender.sendMessage("Unregistered " + args[1] + ". They must create a new account.");
            return true;
        }
        sender.sendMessage("Usage: /rauth <unregister <player> | reload>");
        return true;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command cmd, String alias, String[] args) {
        List<String> out = new ArrayList<>();
        if (cmd.getName().equalsIgnoreCase("rauth") && sender.hasPermission("rolixauth.admin")) {
            if (args.length == 1) {
                for (String s : new String[]{"unregister", "reload"}) {
                    if (s.startsWith(args[0].toLowerCase())) out.add(s);
                }
            } else if (args.length == 2 && args[0].equalsIgnoreCase("unregister")) {
                for (Player p : Bukkit.getOnlinePlayers()) {
                    if (p.getName().toLowerCase().startsWith(args[1].toLowerCase())) out.add(p.getName());
                }
            }
        }
        return out;
    }

    // ---------- Events ----------
    @EventHandler(priority = EventPriority.LOWEST)
    public void onJoin(PlayerJoinEvent e) {
        startAuth(e.getPlayer());
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) {
        UUID id = e.getPlayer().getUniqueId();
        authenticated.remove(id);
        attempts.remove(id);
        BukkitTask t = timeouts.remove(id);
        if (t != null) t.cancel();
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onMove(PlayerMoveEvent e) {
        if (!isLocked(e.getPlayer())) return;
        Location from = e.getFrom();
        Location to = e.getTo();
        if (to == null) return;
        if (from.getX() != to.getX() || from.getY() != to.getY() || from.getZ() != to.getZ()) {
            Location back = from.clone();
            back.setYaw(to.getYaw());
            back.setPitch(to.getPitch());
            e.setTo(back);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onChat(AsyncChatEvent e) {
        if (isLocked(e.getPlayer())) {
            e.setCancelled(true);
            e.getPlayer().sendMessage(Component.text("Please log in first.", NamedTextColor.RED));
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onCommandUse(PlayerCommandPreprocessEvent e) {
        if (!isLocked(e.getPlayer())) return;
        String msg = e.getMessage();
        if (msg.startsWith("/")) msg = msg.substring(1);
        String first = msg.split(" ")[0].toLowerCase();
        int colon = first.indexOf(':');
        if (colon >= 0) first = first.substring(colon + 1);
        if (!ALLOWED_COMMANDS.contains(first)) {
            e.setCancelled(true);
            e.getPlayer().sendMessage(Component.text("Please log in first.", NamedTextColor.RED));
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInteract(PlayerInteractEvent e) {
        if (isLocked(e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInteractEntity(PlayerInteractEntityEvent e) {
        if (isLocked(e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onBreak(BlockBreakEvent e) {
        if (isLocked(e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlace(BlockPlaceEvent e) {
        if (isLocked(e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDrop(PlayerDropItemEvent e) {
        if (isLocked(e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPickup(EntityPickupItemEvent e) {
        if (e.getEntity() instanceof Player && isLocked((Player) e.getEntity())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInventoryClick(InventoryClickEvent e) {
        if (e.getWhoClicked() instanceof Player && isLocked((Player) e.getWhoClicked())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInventoryOpen(InventoryOpenEvent e) {
        if (e.getPlayer() instanceof Player && isLocked((Player) e.getPlayer())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDamage(EntityDamageEvent e) {
        if (e.getEntity() instanceof Player && isLocked((Player) e.getEntity())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDamageDealt(EntityDamageByEntityEvent e) {
        if (e.getDamager() instanceof Player && isLocked((Player) e.getDamager())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onFood(FoodLevelChangeEvent e) {
        if (e.getEntity() instanceof Player && isLocked((Player) e.getEntity())) e.setCancelled(true);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onTarget(EntityTargetLivingEntityEvent e) {
        if (e.getTarget() instanceof Player && isLocked((Player) e.getTarget())) e.setCancelled(true);
    }
}
