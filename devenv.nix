{ config, lib, pkgs, ... }:

let
  # Nixpkgs still ships Perl 5.42. Use its build recipe with the CPAN 5.44.0 release.
  perl = pkgs.perl.override {
    self = perl;
    version = "5.44.0";
    sha256 = "sha256-O4VQZrkkkctA6Gr/scpX0aOIqkPlG5HHgGoywvZflsM=";
  };

  perlWithPackages = perl.withPackages (ps:
    let
      ourPkgVersion = ps.buildPerlPackage {
        pname = "Dist-Zilla-Plugin-OurPkgVersion";
        version = "0.21";
        src = pkgs.fetchurl {
          url = "https://cpan.metacpan.org/authors/id/P/PL/PLICEASE/Dist-Zilla-Plugin-OurPkgVersion-0.21.tar.gz";
          hash = "sha256-duOGHwPwrYdDIIlTA0lHjzPdB7Vt9lD4uXEVPC5C0CE=";
        };
        propagatedBuildInputs = with ps; [ DistZilla MooseXTypesPerl PPI namespaceautoclean ];
        nativeCheckInputs = with ps; [ TestDeep TestException TestVersion ];
      };

      githubMeta = ps.buildPerlPackage {
        pname = "Dist-Zilla-Plugin-GithubMeta";
        version = "0.58";
        src = pkgs.fetchurl {
          url = "https://cpan.metacpan.org/modules/by-module/Dist/Dist-Zilla-Plugin-GithubMeta-0.58.tar.gz";
          hash = "sha256-333RFneUJS/Uu0qtGuSHqh3JYQnV0Zp/bN6kLDnFD3A=";
        };
        propagatedBuildInputs = with ps; [ DistZilla MooseXTypesURI ];
        nativeCheckInputs = with ps; [ TestDeep pkgs.git ];
      };
    in
    with ps; [
      commonsense
      ConfigGeneral
      CryptArgon2
      CryptURandom
      DBI
      DBDPg
      IOAll
      JSONXS
      libwwwperl
      ListMoreUtils
      LogDispatch
      LWPProtocolHttps
      Mojolicious
      Moose
      ParamsValidate
      TermReadKey
      TryTiny
      XMLLibXML
      XMLSimple

      DistZilla
      DistZillaPluginTestEOL
      DistZillaPluginTestKwalitee
      DistZillaPluginTestPerlCritic
      ModuleCPANfile
      githubMeta
      ourPkgVersion
    ]);

  # DatabasePort is a preferred port for the development PostgreSQL listener.
  databasePortLines = builtins.filter
    (line: builtins.match "[ \t]*DatabasePort([ \t=].*)?" line != null)
    (lib.splitString "\n" (builtins.readFile ./repositorio.conf));
  databaseBasePort =
    if databasePortLines == [ ] then 5432
    else if builtins.length databasePortLines != 1 then
      throw "Set DatabasePort only once in repositorio.conf"
    else
      let
        match = builtins.match "[ \t]*DatabasePort[ \t]*=[ \t]*([1-9][0-9]{0,4})[ \t]*(#.*)?"
          (lib.removeSuffix "\r" (builtins.head databasePortLines));
        port = if match == null then 0 else builtins.fromJSON (builtins.head match);
      in
      if port >= 1 && port <= 65535 then port
      else throw "Set DatabasePort = <1-65535> in repositorio.conf";

  databasePort = config.processes.postgres.ports.main.value;
  databaseSocket = lib.escapeShellArg config.services.postgres.settings.unix_socket_directories;
  backendPort = config.processes.backend.ports.http.value;
  frontendPort = config.processes.frontend.ports.http.value;
  backendUrl = "http://127.0.0.1:${toString backendPort}";
  frontendUrl = "http://127.0.0.1:${toString frontendPort}/admin";
in
{
  packages = [ perlWithPackages pkgs.git pkgs.trivy pkgs.xz pkgs.zstd ];

  languages.javascript = {
    enable = true;
    package = pkgs.nodejs_22;
    npm.enable = true;
    directory = "admin";
  };

  services.postgres = {
    enable = true;
    package = pkgs.postgresql_17;
    listen_addresses = "127.0.0.1";
    port = databaseBasePort;
    settings.password_encryption = "scram-sha-256";
    hbaConf = ''
      local all all peer
      host repositorio all 127.0.0.1/32 scram-sha-256
    '';
    initialDatabases = [{ name = "repositorio"; }];
  };

  # MakeMaker calls the underlying Perl directly via $^X.
  env.PERL5LIB = "${perlWithPackages}/${perl.libPrefix}";
  env.REPOSITORIO_DB_DSN = "dbi:Pg:dbname=repositorio;host=127.0.0.1;port=${toString databasePort}";
  env.PGPASSFILE = "${config.env.DEVENV_STATE}/repositorio/pgpass";

  # The PostgreSQL readiness probe needs to run before TCP credentials are provisioned.
  processes.postgres.ready.exec = lib.mkForce ''
    test -f "$PGDATA/.devenv_initialized" &&
      PGHOST=${databaseSocket} psql -XqAt -d template1 -c 'SELECT 1' > /dev/null
  '';

  processes.backend = {
    ports.http.allocate = 3002;
    after = [ "devenv:processes:postgres" ];
    ready = {
      http.get.port = backendPort;
      period = 1;
    };
    exec = ''
      set -e
      mkdir -p "$DEVENV_STATE/repositorio/packages"
      cd "$DEVENV_STATE/repositorio"
      if [ ! -e repositorio.conf ]; then
        printf '%s\n' 'RepositoryRoot = packages' 'TagStyle = TopDir' > repositorio.conf
      fi
      local_role=$(id -un)
      if [ -z "''${REPOSITORIO_DB_PASSWORD:-}" ] && [ "''${REPOSITORIO_DB_USER:-$local_role}" = "$local_role" ]; then
        (
          postgres_local() {
            PGHOST=${databaseSocket} PGUSER="$local_role" psql -Xq -v ON_ERROR_STOP=1 -d repositorio "$@"
          }
          umask 077
          needs_password=$(postgres_local -Atc 'SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = current_user')
          if [ "$needs_password" = t ]; then
            perl -MCrypt::URandom -e 'print unpack("H*", Crypt::URandom::urandom(32)), "\n"' > postgres-password
            printf "ALTER ROLE CURRENT_USER PASSWORD '%s';\n" "$(cat postgres-password)" | postgres_local
          elif [ ! -s postgres-password ]; then
            echo 'The local PostgreSQL role already has a password. Set REPOSITORIO_DB_PASSWORD to use it.' >&2
            exit 1
          fi
          pgpass_temp=$(mktemp "$PGPASSFILE.XXXXXX")
          printf '127.0.0.1:%s:repositorio:%s:%s\n' "${toString databasePort}" "$local_role" "$(cat postgres-password)" > "$pgpass_temp"
          mv "$pgpass_temp" "$PGPASSFILE"
        )
      fi
      echo "Repositorio PostgreSQL: 127.0.0.1:${toString databasePort}"
      perl "$DEVENV_ROOT/bin/repositorio" --db-init
      exec perl "$DEVENV_ROOT/bin/repositorio" --server daemon -- --listen ${backendUrl}
    '';
  };

  processes.frontend = {
    ports.http.allocate = 3001;
    after = [ "devenv:processes:backend" ];
    cwd = "${config.devenv.root}/admin";
    env = {
      REPOSITORIO_API_URL = backendUrl;
      REPOSITORIO_COOKIE_SECURE = "false";
    };
    ready = {
      http.get = { port = frontendPort; path = "/admin"; };
      period = 2;
      probe_timeout = 5;
    };
    exec = ''
      set -e
      if [ ! -x node_modules/.bin/next ] || ! cmp -s package-lock.json node_modules/.repositorio-package-lock.json; then
        npm ci --include=dev
        cp package-lock.json node_modules/.repositorio-package-lock.json
      fi
      echo "Repositorio administration: ${frontendUrl}"
      exec ./node_modules/.bin/next dev --hostname 127.0.0.1 --port ${toString frontendPort}
    '';
  };

  enterTest = ''
    perl -e 'die "Expected Perl v5.44.0, got $^V\n" unless $^V == v5.44.0' &&
      prove -l t
  '';
}
