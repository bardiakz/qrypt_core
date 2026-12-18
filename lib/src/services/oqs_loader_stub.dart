// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

class OqsLoader {
  static String getExecutableDir() => '';

  static void initialize({
    String? libraryPath,
    String? releaseArchiveRoot,
    List<String> extraSearchPaths = const [],
  }) {
    // Native liboqs is not loaded on Web.
  }
}
