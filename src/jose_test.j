# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

/**
 * White-box tests for the deck: jennifer test src/jose_test.j
 *
 * The overlay is compiled with the module, so it reaches the private
 * helpers; each topic's tests are in topics/<topic>_test.j, the RFC and
 * cookbook vectors in topics/fixtures/.
 */
use testing;
use time;

import "jwt.j" as jwt;

include "topics/core_test.j";
include "topics/jwk_test.j";
include "topics/keywrap_test.j";
include "topics/content_test.j";
include "topics/jwe_test.j";
include "topics/keymgmt_test.j";
include "topics/jws_test.j";
include "topics/nested_test.j";
