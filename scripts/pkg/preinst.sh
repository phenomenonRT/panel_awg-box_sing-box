#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
# запасная копия: при переходе со старого пакета менеджер удалит бинарник, а скачать новый может не получиться
[ -f @BIN@ ] && cp @BIN@ /tmp/corepanel.prev 2>/dev/null
exit 0
