"""Validate the re-signed lists against the trusted-list schema of ETSI TS 119 612 V2.4.1 and the XAdES schema.

Usage: python -I experiment/check_schema.py <schema dir> <output dir of resign_lists.py> <snapshot dir>

The schema dir holds 19612_xsd.xsd (tag v2.4.1 of https://forge.etsi.org/rep/esi/x19_612_trusted_lists),
XAdES01903v132-201601.xsd (https://uri.etsi.org/01903/v1.3.2/), xmldsig-core-schema.xsd and xml.xsd (W3C).
The schemas are copied to <output dir>/schema-local with local schema locations. The contents of ds:Object are
validated laxly by the XML signature schema, so with the XAdES schema loaded the qualifying properties, including
the countersignature, are validated too. A last check appends a second ds:Signature to a classically signed list,
as two parallel signatures would require.
"""
import collections
import copy
import pathlib
import sys

from lxml import etree

DS = "http://www.w3.org/2000/09/xmldsig#"
LOCAL = {
    "http://www.w3.org/2001/xml.xsd": "xml.xsd",
    "http://www.w3.org/TR/2008/REC-xmldsig-core-20080610/xmldsig-core-schema.xsd": "xmldsig-core-schema.xsd",
}
WRAPPER = """<xsd:schema xmlns:xsd="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:wrapper">
  <xsd:import namespace="http://uri.etsi.org/02231/v2#" schemaLocation="19612_xsd.xsd"/>
  <xsd:import namespace="http://uri.etsi.org/01903/v1.3.2#" schemaLocation="XAdES01903v132-201601.xsd"/>
</xsd:schema>
"""
DATA_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=True)


def load_schema(schema_dir, local_dir):
    local_dir.mkdir(parents=True, exist_ok=True)
    for name in ("19612_xsd.xsd", "XAdES01903v132-201601.xsd", "xmldsig-core-schema.xsd", "xml.xsd"):
        text = (schema_dir / name).read_text(encoding="utf-8")
        for remote, local in LOCAL.items():
            text = text.replace(f'schemaLocation="{remote}"', f'schemaLocation="{local}"')
        (local_dir / name).write_text(text, encoding="utf-8")
    (local_dir / "wrapper.xsd").write_text(WRAPPER, encoding="utf-8")
    # The W3C signature schema uses internal entities; the network stays closed.
    parser = etree.XMLParser(no_network=True, load_dtd=True)
    return etree.XMLSchema(etree.parse(str(local_dir / "wrapper.xsd"), parser))


def check(schema, tree):
    if schema.validate(tree):
        return "valid"
    err = schema.error_log.filter_from_errors()[0]
    return f"invalid: {err.message[:120]}"


def main():
    schema_dir, out, snapshot = (pathlib.Path(a) for a in sys.argv[1:4])
    schema = load_schema(schema_dir, out / "schema-local")
    sources = {"original": snapshot}
    sources.update({v: out / v for v in ("classical", "pq", "pq-xmlsec-uri", "hybrid", "hybrid-xmlsec-uri", "counter-control", "stripped")})
    for label, folder in sources.items():
        outcomes = collections.Counter()
        for path in sorted(folder.glob("*.xml")):
            if path.stem == "UK":
                continue
            outcome = check(schema, etree.parse(str(path), DATA_PARSER))
            outcomes[outcome] += 1
            if outcome != "valid":
                print(f"{label}\t{path.stem}\t{outcome}")
        for outcome, n in outcomes.items():
            print(f"summary\t{label}\t{n}\t{outcome}")
    outcomes = collections.Counter()
    for path in sorted((out / "classical").glob("*.xml")):
        tree = etree.parse(str(path), DATA_PARSER)
        root = tree.getroot()
        second = copy.deepcopy(root.find(f"{{{DS}}}Signature"))
        second.set("Id", "sig-parallel")
        root.append(second)
        outcomes[check(schema, tree)] += 1
    for outcome, n in outcomes.items():
        print(f"summary\tparallel\t{n}\t{outcome}")
    # Negative control: an undeclared element inside the countersignature property must be reported, which shows
    # that the XAdES content is validated and not skipped.
    outcomes = collections.Counter()
    for path in sorted((out / "hybrid").glob("*.xml")):
        tree = etree.parse(str(path), DATA_PARSER)
        holder = tree.getroot().find(".//{http://uri.etsi.org/01903/v1.3.2#}CounterSignature")
        etree.SubElement(holder, "{http://uri.etsi.org/01903/v1.3.2#}Undeclared")
        outcomes[check(schema, tree)] += 1
    for outcome, n in outcomes.items():
        print(f"summary\tcontrol\t{n}\t{outcome}")


if __name__ == "__main__":
    main()
