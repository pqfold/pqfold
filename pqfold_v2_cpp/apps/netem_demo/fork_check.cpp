// SPDX-FileCopyrightText: 2026 Andrii Kostin (andykostin1-maker)
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-PQFold-Commercial

#define main pqfold_full_session_test_main
#include "../../tests/test_session_cpp.cpp"
#undef main

int main() {
    try {
        rollback();
        std::cout << "FORK_LOCKED session regression: PASS\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
