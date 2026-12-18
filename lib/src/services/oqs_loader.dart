// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

export 'oqs_loader_io.dart'
    if (dart.library.html) 'oqs_loader_stub.dart'
    if (dart.library.js_interop) 'oqs_loader_stub.dart';
