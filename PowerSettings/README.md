# Power settings

Two ConnectWise Automate computer scripts for client machines. Import them once, then run or schedule them against the clients, locations, or computer search you want. The Automate agent on each selected computer applies the change. They match the Power tools already in ScToolLauncher. The launcher is unchanged.

| Script | What it changes |
| --- | --- |
| `Disable-FastStartup.ps1` | `HiberbootEnabled` = 0. The next shutdown is a full shutdown. Hibernate stays available. |
| `Disable-AcSleepAndHibernate.ps1` | Active plan only. Plugged-in sleep and hibernate idle become Never. |

Neither script turns hibernate off, deletes `hiberfil.sys`, or changes battery, display timeout, lid, or power buttons. A domain power policy can put either change back.

`-CheckOnly` reports the current value and writes nothing.

## Import into Automate

1. Control Center: **System → General → Import → XML Expansion**.
2. Choose [Automate-PowerScripts.xml](Automate-PowerScripts.xml).
3. The scripts land in a folder named **Power**:
   - Turn Fast Startup off
   - No sleep or hibernate while plugged in
4. In Control Center, select the client computers (or a location or search) and run or schedule the scripts there. The agent on each of those computers runs the step. Each script is one **Execute Script** step: PowerShell Bypass, Run as Admin. The output is stored in `@powerresult@` and written to that computer's script log.

The file is generated from the two scripts. After editing a `.ps1`, rebuild it:

```powershell
.\Export-AutomatePowerScripts.ps1
```

Import uses script ids 880001 and 880002 and folder id 880000. Re-importing the same file updates those GUIDs. If Control Center says one of those ids already belongs to a different script, do not import over it. Use the paste steps below.

## Paste, if the XML import does not load

For each script, in the Automation script tree:

1. Right-click **Scripts** and create a folder named Power if you want one.
2. New script. Name it from the table above.
3. Add **Execute Script**.
4. Script type: **PowerShell Bypass**. Credentials: **Run as Admin**.
5. Paste the whole `.ps1` into Script to Execute. Leave parameters empty. Do not add `-CheckOnly`.
6. Variable: `powerresult`.
7. Add **Script Log** with message `@powerresult@`.
8. Save. Send it to one client computer first and read that computer's script log before scheduling it across a location or search.

Fast Startup takes effect on that computer's next shutdown.
