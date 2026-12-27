/*
 * SPDX-FileCopyrightText: 2026 The Evolution X Project
 * SPDX-License-Identifier: GPL-3.0-only
 */

package androidx.preference

@Suppress("UNCHECKED_CAST")
public inline operator fun <reified T : Preference> PreferenceGroup.get(key: CharSequence): T? =
    findPreference(key.toString())

public operator fun PreferenceGroup.get(index: Int): Preference = getPreference(index)

public inline val PreferenceGroup.size: Int
    get() = preferenceCount
