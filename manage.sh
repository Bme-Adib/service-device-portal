#!/usr/bin/env bash
# =============================================================================
# manage.sh — Interactive Git/GitHub & Docker Compose Management Script
# Dynamically reads services/containers from database/docker-compose.yml
# so it always stays up to date as the project evolves.
# =============================================================================

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/database/docker-compose.yml"
ENV_FILE="$SCRIPT_DIR/database/.env"

# Colors
if [[ -t 1 ]]; then
  RED='\033[0;31m'
  GREEN='\033[0;32m'
  YELLOW='\033[1;33m'
  BLUE='\033[0;34m'
  CYAN='\033[0;36m'
  BOLD='\033[1m'
  DIM='\033[2m'
  NC='\033[0m'
else
  RED='' GREEN='' YELLOW='' BLUE='' CYAN='' BOLD='' DIM='' NC=''
fi

# Detect docker compose command (v2 plugin or v1 standalone)
if docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE_CMD=(docker-compose)
else
  echo -e "${RED}Error: Neither 'docker compose' nor 'docker-compose' is installed.${NC}"
  exit 1
fi

dc() {
  if [[ -f "$ENV_FILE" ]]; then
    "${COMPOSE_CMD[@]}" --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
  else
    "${COMPOSE_CMD[@]}" -f "$COMPOSE_FILE" "$@"
  fi
}

pause() {
  echo ""
  read -r -p "Press Enter to continue..." _
}

header() {
  clear 2>/dev/null || true
  local branch
  branch="$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "N/A")"
  echo -e "${CYAN}${BOLD}============================================================${NC}"
  echo -e "${CYAN}${BOLD}  TSR Portal — Git & Docker Manager${NC}"
  echo -e "${DIM}  Repo: $SCRIPT_DIR  |  Branch: $branch${NC}"
  echo -e "${CYAN}${BOLD}============================================================${NC}"
}

# Dynamically list compose services
get_services() {
  dc config --services 2>/dev/null
}

# Dynamically list all containers (compose + any running/stopped docker containers)
select_container() {
  local prompt_msg="${1:-Select a container}"
  local containers=()
  while IFS= read -r line; do
    [[ -n "$line" ]] && containers+=("$line")
  done < <(docker ps -a --format '{{.Names}}\t{{.Status}}\t{{.Image}}' 2>/dev/null)

  if [[ ${#containers[@]} -eq 0 ]]; then
    echo -e "${YELLOW}No Docker containers found.${NC}"
    return 1
  fi

  echo -e "\n${BOLD}${prompt_msg}:${NC}"
  local i=1
  for c in "${containers[@]}"; do
    local name status image
    IFS=$'\t' read -r name status image <<< "$c"
    echo -e "  ${CYAN}$i)${NC} ${BOLD}$name${NC} ${DIM}($status — $image)${NC}"
    ((i++))
  done
  echo -e "  ${CYAN}0)${NC} Back"

  local choice
  read -r -p "Choice: " choice
  if [[ "$choice" == "0" || -z "$choice" ]]; then
    return 1
  fi
  if ! [[ "$choice" =~ ^[0-9]+$ ]] || (( choice < 1 || choice > ${#containers[@]} )); then
    echo -e "${RED}Invalid selection.${NC}"
    return 1
  fi

  local selected="${containers[$((choice - 1))]}"
  SELECTED_CONTAINER="${selected%%$'\t'*}"
  return 0
}

select_service() {
  local prompt_msg="${1:-Select a service}"
  local allow_all="${2:-yes}"
  local services=()
  while IFS= read -r s; do
    [[ -n "$s" ]] && services+=("$s")
  done < <(get_services)

  if [[ ${#services[@]} -eq 0 ]]; then
    echo -e "${RED}Could not read services from $COMPOSE_FILE${NC}"
    return 1
  fi

  echo -e "\n${BOLD}${prompt_msg}:${NC}"
  local i=1
  for s in "${services[@]}"; do
    echo -e "  ${CYAN}$i)${NC} $s"
    ((i++))
  done
  if [[ "$allow_all" == "yes" ]]; then
    echo -e "  ${CYAN}a)${NC} All services"
  fi
  echo -e "  ${CYAN}0)${NC} Back"

  local choice
  read -r -p "Choice: " choice
  if [[ "$choice" == "0" || -z "$choice" ]]; then
    return 1
  fi
  if [[ "$allow_all" == "yes" && ( "$choice" == "a" || "$choice" == "A" ) ]]; then
    SELECTED_SERVICE=""
    return 0
  fi
  if ! [[ "$choice" =~ ^[0-9]+$ ]] || (( choice < 1 || choice > ${#services[@]} )); then
    echo -e "${RED}Invalid selection.${NC}"
    return 1
  fi

  SELECTED_SERVICE="${services[$((choice - 1))]}"
  return 0
}

# --- Git Actions -------------------------------------------------------------

git_status_view() {
  echo -e "\n${BOLD}Git Status:${NC}"
  git -C "$SCRIPT_DIR" status -sb
  echo -e "\n${BOLD}Recent Commits:${NC}"
  git -C "$SCRIPT_DIR" log -n 5 --oneline --decorate
  pause
}

git_commit_push() {
  echo -e "\n${BOLD}Current Git Status:${NC}"
  git -C "$SCRIPT_DIR" status -sb

  if [[ -z "$(git -C "$SCRIPT_DIR" status --porcelain)" ]]; then
    echo -e "\n${YELLOW}Working tree is clean. Nothing to commit.${NC}"
    read -r -p "Push existing local commits to GitHub anyway? [y/N]: " push_only
    if [[ "$push_only" =~ ^[Yy]$ ]]; then
      local branch
      branch="$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref HEAD)"
      git -C "$SCRIPT_DIR" push -u origin "$branch"
    fi
    pause
    return
  fi

  echo ""
  read -r -p "Stage all changes (git add -A)? [Y/n]: " stage_all
  if [[ "$stage_all" =~ ^[Nn]$ ]]; then
    echo -e "${YELLOW}Cancelled.${NC}"
    pause
    return
  fi

  git -C "$SCRIPT_DIR" add -A
  echo -e "\n${BOLD}Staged changes:${NC}"
  git -C "$SCRIPT_DIR" status -sb

  local default_msg="Update $(date '+%Y-%m-%d %H:%M:%S')"
  echo ""
  read -r -p "Commit message [$default_msg]: " commit_msg
  commit_msg="${commit_msg:-$default_msg}"

  if ! git -C "$SCRIPT_DIR" commit -m "$commit_msg"; then
    echo -e "${RED}Commit failed.${NC}"
    pause
    return
  fi

  local branch
  branch="$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref HEAD)"
  echo -e "\n${BLUE}Pushing to origin/$branch...${NC}"
  if git -C "$SCRIPT_DIR" push -u origin "$branch"; then
    echo -e "${GREEN}Successfully pushed to GitHub (origin/$branch).${NC}"
  else
    echo -e "${RED}Push failed. You may need to pull/rebase first.${NC}"
  fi
  pause
}

git_pull_repo() {
  local branch
  branch="$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref HEAD)"
  echo -e "\n${BLUE}Pulling latest from origin/$branch...${NC}"
  git -C "$SCRIPT_DIR" pull --rebase origin "$branch"
  pause
}

# --- Docker Actions ----------------------------------------------------------

docker_up() {
  echo -e "\n${BOLD}Docker Up Options:${NC}"
  echo -e "  ${CYAN}1)${NC} Start containers (docker compose up -d)"
  echo -e "  ${CYAN}2)${NC} Rebuild & start containers (docker compose up -d --build)"
  echo -e "  ${CYAN}3)${NC} Start specific service"
  echo -e "  ${CYAN}0)${NC} Back"
  read -r -p "Choice: " opt
  case "$opt" in
    1) dc up -d ;;
    2) dc up -d --build ;;
    3)
      if select_service "Start which service" "no"; then
        dc up -d "$SELECTED_SERVICE"
      fi
      ;;
    0|"") return ;;
    *) echo -e "${RED}Invalid option.${NC}" ;;
  esac
  pause
}

docker_down() {
  echo -e "\n${BOLD}Docker Down Options:${NC}"
  echo -e "  ${CYAN}1)${NC} Stop & remove containers (keeps database volumes)"
  echo -e "  ${CYAN}2)${NC} Stop a specific service"
  echo -e "  ${RED}3)${NC} Stop & remove containers + volumes (WIPES DB DATA)"
  echo -e "  ${CYAN}0)${NC} Back"
  read -r -p "Choice: " opt
  case "$opt" in
    1) dc down ;;
    2)
      if select_service "Stop which service" "no"; then
        dc stop "$SELECTED_SERVICE"
      fi
      ;;
    3)
      read -r -p "Type 'DELETE' to confirm wiping volumes: " confirm
      if [[ "$confirm" == "DELETE" ]]; then
        dc down -v
      else
        echo -e "${YELLOW}Cancelled.${NC}"
      fi
      ;;
    0|"") return ;;
    *) echo -e "${RED}Invalid option.${NC}" ;;
  esac
  pause
}

docker_restart() {
  if select_service "Restart which service" "yes"; then
    if [[ -z "$SELECTED_SERVICE" ]]; then
      dc restart
    else
      dc restart "$SELECTED_SERVICE"
    fi
    pause
  fi
}

docker_status() {
  echo -e "\n${BOLD}Compose Services:${NC}"
  dc ps -a
  echo -e "\n${BOLD}All Running Containers (Resource Usage):${NC}"
  docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}" 2>/dev/null || true
  pause
}

docker_logs() {
  if select_service "View logs for" "yes"; then
    echo ""
    read -r -p "Follow logs live (-f)? [Y/n]: " follow
    read -r -p "Number of lines to tail [100]: " tail_n
    tail_n="${tail_n:-100}"

    local args=(logs --tail="$tail_n")
    if [[ ! "$follow" =~ ^[Nn]$ ]]; then
      args+=(-f)
      echo -e "${DIM}Press Ctrl+C to stop following logs and return to menu...${NC}"
    fi
    [[ -n "$SELECTED_SERVICE" ]] && args+=("$SELECTED_SERVICE")

    # Trap Ctrl+C so it returns to menu instead of exiting manage.sh
    trap 'echo -e "\n${YELLOW}Stopped log stream.${NC}"' INT
    dc "${args[@]}"
    trap - INT
    pause
  fi
}

docker_inspect_container() {
  if select_container "Inspect which container"; then
    echo -e "\n${BOLD}Inspecting: $SELECTED_CONTAINER${NC}"
    echo -e "  ${CYAN}1)${NC} Summary (State, IP, Mounts, Ports, Env keys)"
    echo -e "  ${CYAN}2)${NC} Full JSON (paged with less)"
    echo -e "  ${CYAN}0)${NC} Back"
    read -r -p "Choice: " opt
    case "$opt" in
      1)
        docker inspect --format '
Name:       {{.Name}}
ID:         {{.Id}}
Image:      {{.Config.Image}}
Status:     {{.State.Status}} (Running: {{.State.Running}}, ExitCode: {{.State.ExitCode}})
StartedAt:  {{.State.StartedAt}}
RestartCnt: {{.RestartCount}}
Networks:   {{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}
Ports:      {{range $p, $conf := .NetworkSettings.Ports}}{{$p}}->{{if $conf}}{{(index $conf 0).HostPort}}{{else}}none{{end}} {{end}}
Mounts:     {{range .Mounts}}
  - {{.Source}} -> {{.Destination}} ({{.Mode}}){{end}}
' "$SELECTED_CONTAINER"
        ;;
      2)
        if command -v less >/dev/null 2>&1; then
          docker inspect "$SELECTED_CONTAINER" | less
        else
          docker inspect "$SELECTED_CONTAINER"
        fi
        ;;
      0|"") return ;;
      *) echo -e "${RED}Invalid option.${NC}" ;;
    esac
    pause
  fi
}

docker_exec_shell() {
  if select_container "Open shell in which container"; then
    echo -e "${DIM}Opening shell in $SELECTED_CONTAINER (type 'exit' to return)...${NC}"
    if ! docker exec -it "$SELECTED_CONTAINER" bash 2>/dev/null; then
      docker exec -it "$SELECTED_CONTAINER" sh
    fi
    pause
  fi
}

# --- Main Menu Loop ----------------------------------------------------------

while true; do
  header
  echo -e "\n${BOLD}Git & GitHub${NC}"
  echo -e "  ${CYAN}1)${NC} Git Status & Recent Commits"
  echo -e "  ${CYAN}2)${NC} Git Add, Commit & Push to GitHub"
  echo -e "  ${CYAN}3)${NC} Git Pull (rebase)"

  echo -e "\n${BOLD}Docker Containers${NC} ${DIM}($COMPOSE_FILE)${NC}"
  echo -e "  ${CYAN}4)${NC} Docker Up (start / rebuild)"
  echo -e "  ${CYAN}5)${NC} Docker Down (stop)"
  echo -e "  ${CYAN}6)${NC} Docker Restart"
  echo -e "  ${CYAN}7)${NC} Docker Status & Stats"
  echo -e "  ${CYAN}8)${NC} Docker Logs"
  echo -e "  ${CYAN}9)${NC} Docker Inspect"
  echo -e "  ${CYAN}10)${NC} Docker Exec Shell (sh/bash)"

  echo -e "\n  ${CYAN}0)${NC} Exit"
  echo ""
  read -r -p "Select an option: " choice

  case "$choice" in
    1) git_status_view ;;
    2) git_commit_push ;;
    3) git_pull_repo ;;
    4) docker_up ;;
    5) docker_down ;;
    6) docker_restart ;;
    7) docker_status ;;
    8) docker_logs ;;
    9) docker_inspect_container ;;
    10) docker_exec_shell ;;
    0)
      echo -e "${GREEN}Goodbye!${NC}"
      exit 0
      ;;
    *)
      echo -e "${RED}Invalid option: $choice${NC}"
      sleep 1
      ;;
  esac
done
