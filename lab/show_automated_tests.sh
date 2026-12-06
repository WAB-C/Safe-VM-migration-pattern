#!/usr/bin/env bash
set -u

project_dir="${1:-/home/migr_user/safe-vm-migration}"
cd "$project_dir" || exit 1

printf '\033[1;36mАВТОМАТИЗИРОВАННОЕ ТЕСТИРОВАНИЕ ПРОГРАММНОГО ПРОТОТИПА\033[0m\n'
printf 'Узел: %s\n' "$(hostname)"
printf 'Дата проверки: %s\n\n' "$(date '+%d.%m.%Y %H:%M:%S')"

if [[ ! -x .venv-lab/bin/python ]]; then
    printf 'ОШИБКА: виртуальное окружение .venv-lab не найдено.\n' >&2
    exit 1
fi

.venv-lab/bin/python -m pytest -o addopts='' -q -p no:warnings
