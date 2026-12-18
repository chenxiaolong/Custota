<!--
    When adding new changelog entries, use [Issue #0] to link to issues and
    [PR #0] to link to pull requests. Then run:

        ./gradlew changelogUpdateLinks

    to update the actual links at the bottom of the file.
-->

### Unreleased

### Version 6.13

* Make error details dialog content scrollable ([PR #238])
* Update dependencies ([PR #239])

### Version 6.12

* Update dependencies for 17 QPR2 support ([PR #236])

### Version 6.11

* When tapping on the notification, bring the existing app into the foreground if it is already open instead of starting another instance ([PR #234])
* Update dependencies, including avbroot 3.40.0 to support OTAs that use zstd in the payload ([PR #235])

### Version 6.10

* Fix support for older x86_64 CPUs that don't support AVX instructions in the prebuilt `custota-tool` binaries ([PR #233])
  * This affected versions >=6.8, which were built after Github Actions upgraded `ubuntu-latest` to Ubuntu 26.04.
* Update dependencies ([PR #232])

### Version 6.9

* Switch from clap to winnow-args for command line argument parsing ([PR #229])
  * Reduces executable size by 5% to 9%, depending on platform.
* Add support for tab completion of `custota-tool` commands ([PR #231])
* Update dependencies ([PR #230])

### Version 6.8

* Add option to require the device to be plugged in before installing updates ([Issue #225], [PR #226])
* Improve line wrapping of the fingerprint and vbmeta digest fields for better readability ([PR #228])
* Update dependencies ([PR #224], [PR #227])

### Version 6.7

* Request URI permissions again when selecting the same local OTA directory ([Issue #221], [PR #222])
  * If Android revokes Custota's permission to the OTA directory, reselecting it will now work. Previously, a different OTA directory had to be selected first.
* Update dependencies ([PR #223])

### Version 6.6

* Improve compatibility with KernelSU metamodules that previously could lead to boot loops ([PR #218])
* Update dependencies ([PR #219])

### Version 6.5

* Add notification action to try installing full OTA if incremental OTA installation fails ([Issue #214], [PR #217])
* Add support for building the app on non-Linux systems ([PR #212])
* Enable MTE on supported devices ([PR #215])
* Update dependencies ([PR #213], [PR #216])

### Version 6.4

* Add support for zstd-compressed payload chunks introduced in Android 17 (payload minor version 10) ([PR #208])

### Version 6.3

* Update dynamic background color to match AOSP Settings ([PR #204])
* Update dependencies ([PR #207])

### Version 6.2

* Update target API version to API 37 (Android 17) ([PR #202])
  * **Action required**: Android 17 now blocks local network connections by default. If the configured OTA server is on the local network, open the app to grant the new local network permission.
* Minor fixes for new Compose UI ([PR #196])

### Version 6.1

* Fix OTA source dialog showing `null` in text box during initial setup ([PR #195])

### Version 6.0

* Port UI to Jetpack Compose and adopt Material 3 Expressive styling ([PR #192], [PR #194])
* Update dependencies ([PR #193])

### Version 5.23

* Update dependencies ([PR #185])
* Remove usage of deprecated `bundleOf()` function ([PR #186])
* Fix titles of switch preferences being truncated when they don't fit ([PR #188])
* Fix missing file errors when installing from a local directory ([Issue #189], [PR #190])
  * This was a regression introduced in version 5.22.

### Version 5.22

* Update dependencies ([PR #175], [PR #179], [PR #181], [PR #184])
* Reenable default proguard optimizations ([PR #174], [PR #176])
  * For folks who want to decode stack traces from log files, the mapping files are now included with the official releases in `mappings.tar.zst`
* custota-selinux: Log libsepol's warning messages when loading or saving the SELinux policy fails ([PR #178])
* custota-selinux: Fix app crash in some setups due to missing userfaultfd type transition rule ([Issue #182], [PR #183])

### Version 5.21

* Add optional (disabled by default) notification that is shown after the post-reboot cleanup finishes ([Issue #170], [PR #171])
* system-ca-certs module: Fix mkdir failing after first boot ([PR #172])
  * If you use this module for adding custom CA certificates, it will need to be regenerated and reinstalled.
* Update dependencies ([PR #173])

### Version 5.20

* Update AGP to 9.0.0 ([PR #163])
* Fix crash when `update_engine` returns certain status codes or error codes ([Issue #167], [PR #168])
  * This was a regression introduced in version 4.9.

### Version 5.19

* Add support for Android 16 QPR2's new SELinux binary policy format ([PR #160])

### Version 5.18

* Add prebuilt custota-tool binaries for aarch64 GNU/Linux and Windows ([PR #158])

### Version 5.17

* Fix regression from version 5.16 where OTA and CSIG files could not be found when using a local directory ([Issue #155], [PR #156])
* Update dependencies ([PR #157])

### Version 5.16

* Remove dependency info block from APK ([PR #151])
* Update dependencies ([PR #152])

### Version 5.15

* Update dependencies and switch to rawzip for zip file handling in custota-tool ([PR #150])

### Version 5.14

* Fix possible crash in some scenarios ([PR #144])
  * This was just an annoyance that didn't block actual operations.
* Work around Android r8 miscompilation bug that caused all errors to show as network pinning errors ([PR #145])

### Version 5.13

* Fix major regression from version 5.12 where settings did not get migrated properly and got reset ([PR #141])
  * **Updating to this version will automatically restore the old settings without any manual intervention.**
  * If noticed your settings get reset in 5.12 and already reconfigured the app, your new settings will not be touched.
* Show exact progress bar (instead of indeterminate progress bar) for the post-reboot cleanup operation ([PR #142])
* Update dependencies ([PR #143])

### Version 5.12

* Add support for direct boot ([PR #140])
  * Automatic update checks and update installs can now run before the device is initially unlocked following a reboot

### Version 5.11

* Update dependencies ([PR #138])
* Add `-V`/`--version` flag to custota-tool ([Issue #136], [PR #137])

### Version 5.10

* Update dependencies and target API 36 ([PR #135])

### Version 5.9

* Show notification for post-reboot OTA cleanup phase even if Custota has no server configured ([PR #133])
* Update dependencies ([PR #134])

### Version 5.8

* Add support for OTAs that list multiple fingerprints in the postconditions metadata ([Issue #129], [PR #130])
* Update dependencies ([PR #131])

### Version 5.7

* Avoid one time installation failure if Custota gets reinstalled after an OTA installation has been attempted ([PR #125])
* Allow turning off forced network pinning for compatibility with WireGuard's kernel mode ([Issue #39], [PR #126])
* Update dependencies ([PR #127])

### Version 5.6

* Don't require network access for background jobs if the OTA installation source is a local directory ([PR #120])
* Add launcher shortcut to quickly check for updates ([PR #121])
* Update dependencies ([PR #122])

### Version 5.5

* Clear invalid JobScheduler XML files on boot ([Issue #116], [PR #117])
  * This is a workaround to prevent crashes if Android happens to reassign Custota's app UID.
* Update dependencies ([PR #118])

### Version 5.4

* Add support for incremental OTAs ([PR #112])
  * Note that generating an incremental OTA is out of scope for Custota (and avbroot). They'll have to be generated using other tools. ([avbroot-inc-ota](https://github.com/chenxiaolong/avbroot-inc-ota) is one such tool, though it is tedious to build and requires compiling AOSP from source.)
* Add new `custota show-csig` subcommand for showing the contents of csig files ([PR #109])
* Switch to using a proper logging library in `custota-tool` ([PR #110])
* Add OS security patch level and vbmeta digest to the list of OS information presented in the UI ([PR #113])
* Cancel periodic background job entirely when automatic update checks are disabled to avoid waking up the device for a no-op ([PR #114])
* Update dependencies ([PR #111], [PR #115])

### Version 5.3

* Rebase icon off latest material system update icon ([PR #102])
* Update all dependencies ([PR #105])
* Only apply the unmetered network and battery level restrictions to the actual OTA installation, not the update check ([Issue #104], [PR #106])
  * This also fixes the post-reboot OTA cleanup monitoring job and the revert update job so that they don't wait for a network connection or sufficient battery before running
* Improve workaround for the Android 15 bug where the periodic update check job is provided with a null `Network` even when a valid network is available ([PR #107])
  * Custota will no longer show the annoying notification about the bug when it is encountered

### Version 5.2

* Enable predictive back gestures ([PR #98])
* Let Magisk/KernelSU handle mounting `/system/etc/selinux/plat_seapp_contexts` ([PR #99], [PR #101])
* Update all dependencies ([PR #100])

### Version 5.1

* Add new `--csig-version` option to custota-tool to allow generating version 1 csig files ([Issue #94], [PR #95])
* Ignore unknown fields in csig files and update JSON files to allow better backwards compatibility in the future ([Issue #94], [PR #96])

### Version 5.0

* Use the vbmeta digest in addition to the fingerprint to determine if the OS is update to date ([Issue #38], [PR #92])
  * This means Custota will now report that an update is available if the OTA's contents changed, even if the OS version remains the same. OTAs where only Magisk/KernelSU/etc. is updated will now be properly detected as updates.
  * This feature bumps the `.csig` file format version from 1 to 2. Older versions of Custota **cannot** read new version 2 files, but newer versions of Custota **can** read old version 1 files.
* Fix Cursor resource leak ([PR #90])
* Minor notification code cleanup ([PR #91])
* Update all dependencies ([PR #93])

### Version 4.13

* Fix compatibility when installed alongside other modules that modify `plat_seapp_contexts` with upcoming versions of Magisk ([PR #89])

### Version 4.12

* Fix custom CA certificates being mounted incorrectly ([Issue #87], [PR #88])
  * If you use custom CA certificates, you will need to regenerate and flash the `system-ca-certs` module

### Version 4.11

* Target API 35 ([PR #82])
* Add support for local directory installation on older devices that use sdcardfs, like the Pixel 4a ([Issue #83], [PR #84])

### Version 4.10

* Fix "OS is already up to date" notification showing after a reboot ([PR #81])

### Version 4.9

* Show notification for OTA cleanup phase following the reboot after an OTA is installed ([PR #78])
* Fix the initializing OTA updater notification message being shown longer than expected ([PR #78])
* Fix the pause, resume, and cancel buttons being shown during phases where they cannot work ([PR #78])
* Show an indeterminate progress bar until the progress reaches 1% because the finalization and cleanup phases don't report any progress ([PR #80])

### Version 4.8

* Fix incorrect gradle inputs causing Rust source code to not be rebuilt ([PR #70])
* Use Material 3 switches for switch preferences ([PR #71])
* Update dependencies ([PR #73])
* custota-selinux: Prevent updating the modification timestamp of `/sys/fs/selinux/load` ([Issue #72], [PR #74])
  * Please note there are no plans to implement further ways of evading detection by apps. This workaround just happened to be easy enough to implement.

### Version 4.7

* Work around Android builds where the job scheduler implementation implementation is broken and returns a null `Network` instance ([Issue #68], [PR #69])
  * This appears to happen to some folks on the Android 15 beta. If this Android bug occurs, Custota will show a notification saying the `Require Unmetered Network` option must be disabled. This is required to work around the bug.

### Version 4.6

* custota-selinux: Move workaround for broken linking on x86_64 from sepatch to cargo-android ([PR #65])
* post-fs-data: Mount `plat_seapp_contexts` directly for better compatibility with other modules also need to modify the file ([PR #66])
* Update checksum for `tensorflow-lite-metadata-0.1.0-rc2.pom` dependency ([PR #67])

### Version 4.5

* Log boot script output to logcat ([PR #62])
* Replace custota-selinux with a new implementation based on the sepatch library ([PR #63])
* Update all dependencies ([PR #64])

### Version 4.4

* Update all dependencies ([PR #59])
* Add prebuilt custota-tool binary for Android (aarch64) ([Issue #60], [PR #61])

### Version 4.3

* Build universal binary for macOS ([PR #57])

### Version 4.2

* Fix `update_engine` failing with `9/DOWNLOAD_TRANSFER_ERROR` on newer Android versions ([PR #56])

### Version 4.1

* Add debug option for installing custom csig validation certs ([Issue #47], [PR #48])
* Update Kotlin and Rust dependencies ([PR #49])
* Work around Android builds that lie about the security patch release in `Build.VERSION.SECURITY_PATCH` ([Issue #51], [PR #52])
* Show a notification instead of hard crashing when Custota's `/system/etc/sysconfig/` is being ignored by Android ([Issue #51], [PR #53])
* Work around crashes due to Android not invalidating the package manager cache when a device has the wrong system time during boot ([Issue #51], [PR #54])

### Version 4.0

This release has no changes for most folks, but does have a breaking change for those using custom CA certificates:

* Custota used to automatically copy all user CA certificates from Android's settings into `update_engine`'s trust store. However, as of Android 14 QPR2, `update_engine` has been changed to use the regular system trust store. Instead of adapting the feature to copy user CA certificates into the system trust store, the feature has been removed because it would impact the entire system instead of just `update_engine`.
* The custom CA certificate use case is still fully supported. The certificate just needs to be explicitly installed now. Please see [this section of the documentation](./README.md#https) for details on how to do so.

Changes:

* Replace automatic installation of user CA certificates with a certificate module zip generator ([Issue #42], [PR #43])

### Version 3.1

* Switch to modifying `/system/etc/selinux/plat_seapp_contexts` ([Issue #40], [PR #41])
  * Fixes `ServiceNotFoundException` when connecting to `update_engine` on Android 14 QPR2 (2024 March security update)

### Version 3.0

Happy New Year! avbroot 3.0.0 was also released today, which added support for patching the system partition's `otacerts.zip`. With that change, Custota's `customotacerts` module is no longer needed.

After updating to an OTA that was patched by avbroot 3.0.0 or newer, the `customotacerts` module can be safely uninstalled.

Changes:

* Update all dependencies ([PR #31])
* Build precompiled `custota-tool` executables as statically linked executables ([PR #32], [PR #35])
* Fix minor clippy warning ([PR #33])
* Remove `customotacerts` module ([PR #34])

### Version 2.5

* Update all dependencies ([PR #26])
* Add support for installing from a local directory ([Issue #25], [PR #27])
* Check for Content-Range in HTTP responses instead of Accept-Ranges ([Issue #29], [PR #30])
  * Fixes compatibility with nginx

### Version 2.4

* Work around GrapheneOS 14 change that causes Custota to crash ([Issue #22], [PR #23])

### Version 2.3

It's Android 14 release day! Any version of Custota can be used to initially upgrade to Android 14, but Custota 2.2 or newer is needed for future OTAs to be installed.

Changes:

* Update dependencies ([PR #17], [PR #20], [PR #21])
* Fix non-UTF-8 paths not being accepted by custota-tool's `--cert` option on Linux ([PR #18])

### Version 2.2

* Fix crash when showing error notification if the app cannot connect to `update_engine` ([Issue #11], [PR #12])
* Explicitly create `/dev/selinux` during boot to fix SELinux patches on Android 14 ([Issue #11], [PR #14])
* Refactor custota-tool to use code from avbroot ([PR #13])

### Version 2.1

* Add Vietnamese translations ([PR #6])
* Fix crash on initial app launch after installation ([Issue #7], [PR #8])
* Add hint text for OTA server URL text box ([Issue #5], [PR #9])
* Document how periodic update checks work ([Issue #5], [PR #10])

### Version 2.0

* Add support for signed OTA metadata ([PR #2])
    * **This is a breaking change.** A new `.csig` file needs to be generated for each OTA. See [the documentation](./README.md#ota-server) for instructions.

### Version 1.1

* Add section for bootloader unlock status ([PR #1])

### Version 1.0

* Initial release

<!-- Do not manually edit the lines below. Use `./gradlew changelogUpdateLinks` to regenerate. -->
[Issue #5]: https://github.com/chenxiaolong/Custota/issues/5
[Issue #7]: https://github.com/chenxiaolong/Custota/issues/7
[Issue #11]: https://github.com/chenxiaolong/Custota/issues/11
[Issue #22]: https://github.com/chenxiaolong/Custota/issues/22
[Issue #25]: https://github.com/chenxiaolong/Custota/issues/25
[Issue #29]: https://github.com/chenxiaolong/Custota/issues/29
[Issue #38]: https://github.com/chenxiaolong/Custota/issues/38
[Issue #39]: https://github.com/chenxiaolong/Custota/issues/39
[Issue #40]: https://github.com/chenxiaolong/Custota/issues/40
[Issue #42]: https://github.com/chenxiaolong/Custota/issues/42
[Issue #47]: https://github.com/chenxiaolong/Custota/issues/47
[Issue #51]: https://github.com/chenxiaolong/Custota/issues/51
[Issue #60]: https://github.com/chenxiaolong/Custota/issues/60
[Issue #68]: https://github.com/chenxiaolong/Custota/issues/68
[Issue #72]: https://github.com/chenxiaolong/Custota/issues/72
[Issue #83]: https://github.com/chenxiaolong/Custota/issues/83
[Issue #87]: https://github.com/chenxiaolong/Custota/issues/87
[Issue #94]: https://github.com/chenxiaolong/Custota/issues/94
[Issue #104]: https://github.com/chenxiaolong/Custota/issues/104
[Issue #116]: https://github.com/chenxiaolong/Custota/issues/116
[Issue #129]: https://github.com/chenxiaolong/Custota/issues/129
[Issue #136]: https://github.com/chenxiaolong/Custota/issues/136
[Issue #155]: https://github.com/chenxiaolong/Custota/issues/155
[Issue #167]: https://github.com/chenxiaolong/Custota/issues/167
[Issue #170]: https://github.com/chenxiaolong/Custota/issues/170
[Issue #182]: https://github.com/chenxiaolong/Custota/issues/182
[Issue #189]: https://github.com/chenxiaolong/Custota/issues/189
[Issue #214]: https://github.com/chenxiaolong/Custota/issues/214
[Issue #221]: https://github.com/chenxiaolong/Custota/issues/221
[Issue #225]: https://github.com/chenxiaolong/Custota/issues/225
[PR #1]: https://github.com/chenxiaolong/Custota/pull/1
[PR #2]: https://github.com/chenxiaolong/Custota/pull/2
[PR #6]: https://github.com/chenxiaolong/Custota/pull/6
[PR #8]: https://github.com/chenxiaolong/Custota/pull/8
[PR #9]: https://github.com/chenxiaolong/Custota/pull/9
[PR #10]: https://github.com/chenxiaolong/Custota/pull/10
[PR #12]: https://github.com/chenxiaolong/Custota/pull/12
[PR #13]: https://github.com/chenxiaolong/Custota/pull/13
[PR #14]: https://github.com/chenxiaolong/Custota/pull/14
[PR #17]: https://github.com/chenxiaolong/Custota/pull/17
[PR #18]: https://github.com/chenxiaolong/Custota/pull/18
[PR #20]: https://github.com/chenxiaolong/Custota/pull/20
[PR #21]: https://github.com/chenxiaolong/Custota/pull/21
[PR #23]: https://github.com/chenxiaolong/Custota/pull/23
[PR #26]: https://github.com/chenxiaolong/Custota/pull/26
[PR #27]: https://github.com/chenxiaolong/Custota/pull/27
[PR #30]: https://github.com/chenxiaolong/Custota/pull/30
[PR #31]: https://github.com/chenxiaolong/Custota/pull/31
[PR #32]: https://github.com/chenxiaolong/Custota/pull/32
[PR #33]: https://github.com/chenxiaolong/Custota/pull/33
[PR #34]: https://github.com/chenxiaolong/Custota/pull/34
[PR #35]: https://github.com/chenxiaolong/Custota/pull/35
[PR #41]: https://github.com/chenxiaolong/Custota/pull/41
[PR #43]: https://github.com/chenxiaolong/Custota/pull/43
[PR #48]: https://github.com/chenxiaolong/Custota/pull/48
[PR #49]: https://github.com/chenxiaolong/Custota/pull/49
[PR #52]: https://github.com/chenxiaolong/Custota/pull/52
[PR #53]: https://github.com/chenxiaolong/Custota/pull/53
[PR #54]: https://github.com/chenxiaolong/Custota/pull/54
[PR #56]: https://github.com/chenxiaolong/Custota/pull/56
[PR #57]: https://github.com/chenxiaolong/Custota/pull/57
[PR #59]: https://github.com/chenxiaolong/Custota/pull/59
[PR #61]: https://github.com/chenxiaolong/Custota/pull/61
[PR #62]: https://github.com/chenxiaolong/Custota/pull/62
[PR #63]: https://github.com/chenxiaolong/Custota/pull/63
[PR #64]: https://github.com/chenxiaolong/Custota/pull/64
[PR #65]: https://github.com/chenxiaolong/Custota/pull/65
[PR #66]: https://github.com/chenxiaolong/Custota/pull/66
[PR #67]: https://github.com/chenxiaolong/Custota/pull/67
[PR #69]: https://github.com/chenxiaolong/Custota/pull/69
[PR #70]: https://github.com/chenxiaolong/Custota/pull/70
[PR #71]: https://github.com/chenxiaolong/Custota/pull/71
[PR #73]: https://github.com/chenxiaolong/Custota/pull/73
[PR #74]: https://github.com/chenxiaolong/Custota/pull/74
[PR #78]: https://github.com/chenxiaolong/Custota/pull/78
[PR #80]: https://github.com/chenxiaolong/Custota/pull/80
[PR #81]: https://github.com/chenxiaolong/Custota/pull/81
[PR #82]: https://github.com/chenxiaolong/Custota/pull/82
[PR #84]: https://github.com/chenxiaolong/Custota/pull/84
[PR #88]: https://github.com/chenxiaolong/Custota/pull/88
[PR #89]: https://github.com/chenxiaolong/Custota/pull/89
[PR #90]: https://github.com/chenxiaolong/Custota/pull/90
[PR #91]: https://github.com/chenxiaolong/Custota/pull/91
[PR #92]: https://github.com/chenxiaolong/Custota/pull/92
[PR #93]: https://github.com/chenxiaolong/Custota/pull/93
[PR #95]: https://github.com/chenxiaolong/Custota/pull/95
[PR #96]: https://github.com/chenxiaolong/Custota/pull/96
[PR #98]: https://github.com/chenxiaolong/Custota/pull/98
[PR #99]: https://github.com/chenxiaolong/Custota/pull/99
[PR #100]: https://github.com/chenxiaolong/Custota/pull/100
[PR #101]: https://github.com/chenxiaolong/Custota/pull/101
[PR #102]: https://github.com/chenxiaolong/Custota/pull/102
[PR #105]: https://github.com/chenxiaolong/Custota/pull/105
[PR #106]: https://github.com/chenxiaolong/Custota/pull/106
[PR #107]: https://github.com/chenxiaolong/Custota/pull/107
[PR #109]: https://github.com/chenxiaolong/Custota/pull/109
[PR #110]: https://github.com/chenxiaolong/Custota/pull/110
[PR #111]: https://github.com/chenxiaolong/Custota/pull/111
[PR #112]: https://github.com/chenxiaolong/Custota/pull/112
[PR #113]: https://github.com/chenxiaolong/Custota/pull/113
[PR #114]: https://github.com/chenxiaolong/Custota/pull/114
[PR #115]: https://github.com/chenxiaolong/Custota/pull/115
[PR #117]: https://github.com/chenxiaolong/Custota/pull/117
[PR #118]: https://github.com/chenxiaolong/Custota/pull/118
[PR #120]: https://github.com/chenxiaolong/Custota/pull/120
[PR #121]: https://github.com/chenxiaolong/Custota/pull/121
[PR #122]: https://github.com/chenxiaolong/Custota/pull/122
[PR #125]: https://github.com/chenxiaolong/Custota/pull/125
[PR #126]: https://github.com/chenxiaolong/Custota/pull/126
[PR #127]: https://github.com/chenxiaolong/Custota/pull/127
[PR #130]: https://github.com/chenxiaolong/Custota/pull/130
[PR #131]: https://github.com/chenxiaolong/Custota/pull/131
[PR #133]: https://github.com/chenxiaolong/Custota/pull/133
[PR #134]: https://github.com/chenxiaolong/Custota/pull/134
[PR #135]: https://github.com/chenxiaolong/Custota/pull/135
[PR #137]: https://github.com/chenxiaolong/Custota/pull/137
[PR #138]: https://github.com/chenxiaolong/Custota/pull/138
[PR #140]: https://github.com/chenxiaolong/Custota/pull/140
[PR #141]: https://github.com/chenxiaolong/Custota/pull/141
[PR #142]: https://github.com/chenxiaolong/Custota/pull/142
[PR #143]: https://github.com/chenxiaolong/Custota/pull/143
[PR #144]: https://github.com/chenxiaolong/Custota/pull/144
[PR #145]: https://github.com/chenxiaolong/Custota/pull/145
[PR #150]: https://github.com/chenxiaolong/Custota/pull/150
[PR #151]: https://github.com/chenxiaolong/Custota/pull/151
[PR #152]: https://github.com/chenxiaolong/Custota/pull/152
[PR #156]: https://github.com/chenxiaolong/Custota/pull/156
[PR #157]: https://github.com/chenxiaolong/Custota/pull/157
[PR #158]: https://github.com/chenxiaolong/Custota/pull/158
[PR #160]: https://github.com/chenxiaolong/Custota/pull/160
[PR #163]: https://github.com/chenxiaolong/Custota/pull/163
[PR #168]: https://github.com/chenxiaolong/Custota/pull/168
[PR #171]: https://github.com/chenxiaolong/Custota/pull/171
[PR #172]: https://github.com/chenxiaolong/Custota/pull/172
[PR #173]: https://github.com/chenxiaolong/Custota/pull/173
[PR #174]: https://github.com/chenxiaolong/Custota/pull/174
[PR #175]: https://github.com/chenxiaolong/Custota/pull/175
[PR #176]: https://github.com/chenxiaolong/Custota/pull/176
[PR #178]: https://github.com/chenxiaolong/Custota/pull/178
[PR #179]: https://github.com/chenxiaolong/Custota/pull/179
[PR #181]: https://github.com/chenxiaolong/Custota/pull/181
[PR #183]: https://github.com/chenxiaolong/Custota/pull/183
[PR #184]: https://github.com/chenxiaolong/Custota/pull/184
[PR #185]: https://github.com/chenxiaolong/Custota/pull/185
[PR #186]: https://github.com/chenxiaolong/Custota/pull/186
[PR #188]: https://github.com/chenxiaolong/Custota/pull/188
[PR #190]: https://github.com/chenxiaolong/Custota/pull/190
[PR #192]: https://github.com/chenxiaolong/Custota/pull/192
[PR #193]: https://github.com/chenxiaolong/Custota/pull/193
[PR #194]: https://github.com/chenxiaolong/Custota/pull/194
[PR #195]: https://github.com/chenxiaolong/Custota/pull/195
[PR #196]: https://github.com/chenxiaolong/Custota/pull/196
[PR #202]: https://github.com/chenxiaolong/Custota/pull/202
[PR #204]: https://github.com/chenxiaolong/Custota/pull/204
[PR #207]: https://github.com/chenxiaolong/Custota/pull/207
[PR #208]: https://github.com/chenxiaolong/Custota/pull/208
[PR #212]: https://github.com/chenxiaolong/Custota/pull/212
[PR #213]: https://github.com/chenxiaolong/Custota/pull/213
[PR #215]: https://github.com/chenxiaolong/Custota/pull/215
[PR #216]: https://github.com/chenxiaolong/Custota/pull/216
[PR #217]: https://github.com/chenxiaolong/Custota/pull/217
[PR #218]: https://github.com/chenxiaolong/Custota/pull/218
[PR #219]: https://github.com/chenxiaolong/Custota/pull/219
[PR #222]: https://github.com/chenxiaolong/Custota/pull/222
[PR #223]: https://github.com/chenxiaolong/Custota/pull/223
[PR #224]: https://github.com/chenxiaolong/Custota/pull/224
[PR #226]: https://github.com/chenxiaolong/Custota/pull/226
[PR #227]: https://github.com/chenxiaolong/Custota/pull/227
[PR #228]: https://github.com/chenxiaolong/Custota/pull/228
[PR #229]: https://github.com/chenxiaolong/Custota/pull/229
[PR #230]: https://github.com/chenxiaolong/Custota/pull/230
[PR #231]: https://github.com/chenxiaolong/Custota/pull/231
[PR #232]: https://github.com/chenxiaolong/Custota/pull/232
[PR #233]: https://github.com/chenxiaolong/Custota/pull/233
[PR #234]: https://github.com/chenxiaolong/Custota/pull/234
[PR #235]: https://github.com/chenxiaolong/Custota/pull/235
[PR #236]: https://github.com/chenxiaolong/Custota/pull/236
[PR #238]: https://github.com/chenxiaolong/Custota/pull/238
[PR #239]: https://github.com/chenxiaolong/Custota/pull/239
