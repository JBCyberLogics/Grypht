fn main() {
    let map = grapht::probe_all();
    let json = serde_json::to_string_pretty(&map).expect("Failed to serialize capability map");
    println!("{}", json);
}
