// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

class ObfuscationProfile {
  ObfuscationProfile({
    required this.id,
    required this.displayName,
    required this.map,
    this.isBuiltIn = false,
    this.updatedAt,
  });

  final String id;
  final String displayName;
  final Map<String, String> map;
  final bool isBuiltIn;
  final DateTime? updatedAt;

  Map<String, dynamic> toJson() {
    return {
      'id': id,
      'displayName': displayName,
      'isBuiltIn': isBuiltIn,
      'updatedAt': updatedAt?.toIso8601String(),
      'map': map,
    };
  }

  factory ObfuscationProfile.fromJson(Map<String, dynamic> json) {
    return ObfuscationProfile(
      id: json['id'] as String,
      displayName: (json['displayName'] as String?) ?? (json['id'] as String),
      isBuiltIn: (json['isBuiltIn'] as bool?) ?? false,
      updatedAt: json['updatedAt'] == null
          ? null
          : DateTime.tryParse(json['updatedAt'] as String),
      map: Map<String, String>.from(
        (json['map'] as Map<String, dynamic>? ?? <String, dynamic>{}),
      ),
    );
  }
}
