// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

import 'dart:io';

/// Returns the parent directory of the running executable.
String resolveExecutableDir() {
  final execPath = Platform.resolvedExecutable;
  return File(execPath).parent.path;
}
