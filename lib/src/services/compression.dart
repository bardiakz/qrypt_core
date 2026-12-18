// Copyright 2026 bardiakz
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0

export 'compression_io.dart'
    if (dart.library.html) 'compression_web.dart'
    if (dart.library.js_interop) 'compression_web.dart';
