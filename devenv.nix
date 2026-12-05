{ pkgs, ... }:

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
in
{
  packages = [ perlWithPackages pkgs.git pkgs.postgresql_17 pkgs.xz pkgs.zstd ];

  # MakeMaker calls the underlying Perl directly via $^X.
  env.PERL5LIB = "${perlWithPackages}/${perl.libPrefix}";

  enterTest = ''
    perl -e 'die "Expected Perl v5.44.0, got $^V\n" unless $^V == v5.44.0' &&
      prove -l t
  '';
}
