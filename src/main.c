#include "sqlhelm.h"
#include <locale.h>

int main(int argc, char **argv) {
    /* Keep stdout/stderr line-oriented for logging and automated testing. */
    setlocale(LC_ALL, "");
    return sqlhelm_application_run(argc, argv);
}
