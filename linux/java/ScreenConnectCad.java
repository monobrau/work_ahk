import com.sun.tools.attach.VirtualMachine;
import java.awt.Component;
import java.awt.Container;
import java.awt.EventQueue;
import java.awt.Window;
import java.io.File;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.swing.AbstractButton;
import javax.swing.JMenu;

/**
 * Presses the Ctrl+Alt+Del button of a running ScreenConnect Java viewer.
 *
 * The viewer forwards every key to the remote computer, so it has no Ctrl+Alt+Home shortcut; its
 * Ctrl+Alt+Del is only a toolbar button and an Essentials menu item. Run as
 * {@code java -cp ScreenConnectCad.jar ScreenConnectCad <viewer pid> <result file>}: it attaches to the
 * viewer, which runs {@link #agentmain} to click that button. The outcome is written to the result file.
 */
public class ScreenConnectCad {
    private static final String COMMAND = "SendSystemKeyCode";

    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            System.err.println("usage: ScreenConnectCad <viewer pid> <result file>");
            System.exit(2);
        }
        String jar = new File(ScreenConnectCad.class.getProtectionDomain().getCodeSource().getLocation().toURI()).getPath();
        VirtualMachine vm = VirtualMachine.attach(args[0]);
        try {
            vm.loadAgent(jar, args[1]);
        } finally {
            vm.detach();
        }
    }

    public static void agentmain(String resultFile, Instrumentation instrumentation) {
        String result;
        try {
            String[] outcome = new String[1];
            Runnable work = () -> outcome[0] = press(Window.getWindows());
            if (EventQueue.isDispatchThread()) {
                work.run();
            } else {
                EventQueue.invokeAndWait(work);
            }
            result = outcome[0];
        } catch (Throwable error) {
            result = "error: " + error;
        }
        try {
            Files.write(Paths.get(resultFile), result.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
            // The attacher reports a missing result file.
        }
    }

    /** Clicks the first Ctrl+Alt+Del button or menu item found, preferring the active window. */
    static String press(Component[] roots) {
        List<Component> ordered = new ArrayList<>(Arrays.asList(roots));
        ordered.sort((a, b) -> Boolean.compare(isActive(b), isActive(a)));
        List<JMenu> opened = new ArrayList<>();
        try {
            for (Component root : ordered) {
                AbstractButton button = find(root, opened);
                if (button != null) {
                    button.doClick(0);
                    return "clicked " + button.getClass().getSimpleName();
                }
            }
            return "not found";
        } finally {
            for (JMenu menu : opened) {
                menu.setSelected(false);
            }
        }
    }

    private static boolean isActive(Component component) {
        return component instanceof Window && ((Window) component).isActive();
    }

    private static AbstractButton find(Component component, List<JMenu> opened) {
        if (component instanceof AbstractButton) {
            String command = ((AbstractButton) component).getActionCommand();
            if (command != null && (command.equals(COMMAND) || command.startsWith(COMMAND + ":"))) {
                return (AbstractButton) component;
            }
        }
        // A menu keeps its items in a popup, which getComponents() does not return, and ScreenConnect
        // fills it in only when the menu is selected. Selecting it does not show the popup.
        if (component instanceof JMenu) {
            ((JMenu) component).setSelected(true);
            opened.add((JMenu) component);
        }
        Component[] children = component instanceof JMenu
                ? ((JMenu) component).getMenuComponents()
                : component instanceof Container ? ((Container) component).getComponents() : new Component[0];
        for (Component child : children) {
            AbstractButton found = find(child, opened);
            if (found != null) {
                return found;
            }
        }
        return null;
    }
}
