/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

//! Tests for the callback-argument form of `owned_boundary`:
//! `owned_boundary(module = "<path>", adopt = "<ident>", args("<param>", ..))`
//! on a synchronous method of a foreign-implemented trait.

use proc_macro2::{Ident, TokenStream, TokenTree};
use quote::{quote, ToTokens};
use syn::{Item, Path};

use super::{
    attributes::ExportFnArgs,
    callback_interface::trait_impl,
    foreign_return_lift,
    item::ImplItem,
    owned_boundary::{consume, reject_remote_input, reject_unconsumed, Consumed},
    scaffolding::gen_ffi_function,
};
use crate::fnsig::FnSignature;

const OPT: &str = r#"owned_boundary(module = "crate::ffi::sensitive_buffer", adopt = "secret_arg", args("point"))"#;
const IMPL_OPT: &str =
    r#"owned_boundary(module = "crate::ffi::sensitive_buffer", lower = "plaintext_bytes")"#;
const SIG: &str = "fn derive(&self, point: Vec<u8>, other: String) -> Result<Vec<u8>, CoreError>;";
const ADOPT: &str = "crate :: ffi :: sensitive_buffer :: secret_arg";

fn with_foreign() -> TokenStream {
    quote!(with_foreign)
}

fn in_trait(attrs: &str, sig: &str) -> String {
    format!("pub trait Prov: Send + Sync {{ {attrs} {sig} }}")
}

fn opted(sig: &str) -> String {
    in_trait(&format!("#[uniffi::method({OPT})]"), sig)
}

fn prepare_with(
    source: &str,
    export_args: TokenStream,
    udl: bool,
) -> syn::Result<(Item, Vec<(Ident, Path)>, Consumed)> {
    let mut item: Item = syn::parse_str(source)?;
    let frl = foreign_return_lift::consume(&mut item, export_args.clone(), udl)?;
    let owned = consume(&mut item, export_args, udl)?;
    Ok((item, frl, owned))
}

fn prepare(source: &str) -> syn::Result<(Item, Vec<(Ident, Path)>, Consumed)> {
    prepare_with(source, with_foreign(), false)
}

fn tokens(source: &str) -> String {
    syn::parse_str::<Item>(source)
        .unwrap()
        .to_token_stream()
        .to_string()
}

/// Every rejection test first proves the accepted form is accepted, so a
/// parser that rejects everything cannot pass them vacuously.
fn control() {
    assert_eq!(
        prepare(&opted(SIG))
            .expect("the control form must be accepted")
            .2
            .args
            .len(),
        1
    );
}

fn assert_all_rejected(cases: &[String]) {
    control();
    let accepted: Vec<&String> = cases.iter().filter(|s| prepare(s).is_ok()).collect();
    assert!(
        accepted.is_empty(),
        "{} of {} cases were accepted but must be rejected: {accepted:#?}",
        accepted.len(),
        cases.len()
    );
}

// ---- parser: accepted forms ----------------------------------------------

#[test]
fn trait_form_is_consumed_and_recorded() {
    let (item, frl, owned) = prepare(&opted(SIG)).unwrap();
    assert!(frl.is_empty() && owned.lowers.is_empty());
    assert_eq!(owned.args.len(), 1);
    let (name, policy) = &owned.args[0];
    assert_eq!(name, "derive");
    assert_eq!(policy.adopt.to_token_stream().to_string(), ADOPT);
    assert_eq!(policy.args, ["point"]);
    assert_eq!(
        item.to_token_stream().to_string(),
        tokens(&in_trait("#[uniffi::method]", SIG))
    );
}

#[test]
fn recorded_args_follow_declaration_order_not_list_order() {
    let attr = r#"#[uniffi::method(owned_boundary(module = "crate::m", adopt = "a", args("point", "key_id")))]"#;
    let sig =
        "fn derive(&self, key_id: Vec<u8>, other: String, point: Vec<u8>) -> Result<Vec<u8>, E>;";
    let (_, _, owned) = prepare(&in_trait(attr, sig)).unwrap();
    assert_eq!(owned.args[0].1.args, ["key_id", "point"]);
}

#[test]
fn accepts_every_foreign_export_form() {
    for export_args in [
        quote!(with_foreign),
        quote!(callback_interface),
        quote!(foreign),
        quote!(rust, foreign),
    ] {
        let (_, _, owned) = prepare_with(&opted(SIG), export_args.clone(), false)
            .unwrap_or_else(|e| panic!("{export_args}: {e}"));
        assert_eq!(owned.args.len(), 1, "{export_args}");
    }
}

#[test]
fn coexists_with_foreign_return_lift_in_either_order() {
    let lift = r#"foreign_return_lift = "crate::ffi::secret_return::lift_bytes""#;
    for attr in [
        format!("#[uniffi::method({lift}, {OPT})]"),
        format!("#[uniffi::method({OPT}, {lift})]"),
    ] {
        let (item, frl, owned) = prepare(&in_trait(&attr, SIG)).unwrap();
        assert_eq!(frl.len(), 1, "{attr}");
        assert_eq!(owned.args.len(), 1, "{attr}");
        assert_eq!(
            item.to_token_stream().to_string(),
            tokens(&in_trait("#[uniffi::method]", SIG)),
            "{attr}"
        );
    }
}

#[test]
fn keeps_every_other_method_option() {
    let attr = format!(r#"#[uniffi::method(name = "foreign", {OPT})]"#);
    let (item, _, owned) = prepare(&in_trait(&attr, SIG)).unwrap();
    assert_eq!(owned.args.len(), 1);
    assert_eq!(
        item.to_token_stream().to_string(),
        tokens(&in_trait(r#"#[uniffi::method(name = "foreign")]"#, SIG))
    );
}

#[test]
fn hooks_each_method_independently_and_leaves_plain_methods_alone() {
    let source = format!(
        r#"pub trait Prov: Send + Sync {{
            #[uniffi::method({OPT})] fn one(&self, point: Vec<u8>) -> Result<(), E>;
            fn plain(&self, point: Vec<u8>) -> Result<(), E>;
            #[uniffi::method(owned_boundary(module = "crate::m", adopt = "b", args("other")))]
            fn two(&self, other: Vec<u8>) -> Result<(), E>;
        }}"#
    );
    let (_, _, owned) = prepare(&source).unwrap();
    let names: Vec<String> = owned.args.iter().map(|(n, _)| n.to_string()).collect();
    assert_eq!(names, ["one", "two"]);
}

#[test]
fn no_hook_trait_input_is_token_identical() {
    for source in [
        "pub trait T { fn f(&self, a: Vec<u8>) -> Result<(), E>; }",
        r#"pub trait T { #[uniffi::method(name = "owned_boundary")] fn f(&self) -> u8; }"#,
    ] {
        let mut item: Item = syn::parse_str(source).unwrap();
        let before = item.to_token_stream().to_string();
        let owned = consume(&mut item, with_foreign(), false).unwrap();
        assert!(owned.lowers.is_empty() && owned.args.is_empty(), "{source}");
        assert_eq!(before, item.to_token_stream().to_string(), "{source}");
    }
}

// ---- parser: fail-closed rejection table ---------------------------------

#[test]
fn rejects_unsupported_trait_contexts() {
    let hook = format!("#[uniffi::method({OPT})]");
    let mut cases = vec![
        // async, no receiver, non-fn items
        opted("async fn derive(&self, point: Vec<u8>) -> Result<Vec<u8>, E>;"),
        opted("fn derive(point: Vec<u8>) -> Result<Vec<u8>, E>;"),
        in_trait(&hook, "const X: u8;"),
        // other item kinds, impl blocks and constructors
        format!("{hook} struct S;"),
        format!("{hook} fn free(point: Vec<u8>) -> Result<(), E> {{ loop {{}} }}"),
        format!("impl Prov for Reader {{ {hook} fn derive(&self, point: Vec<u8>) -> Result<(), E> {{ loop {{}} }} }}"),
        format!("impl Reader {{ {hook} pub fn derive(&self, point: Vec<u8>) -> Result<(), E> {{ loop {{}} }} }}"),
        in_trait(
            &format!("#[uniffi::constructor({OPT})]"),
            "fn new(point: Vec<u8>) -> Result<(), E>;",
        ),
        // the impl-method form on a trait method, and the trait form on an
        // impl method
        in_trait(&format!("#[uniffi::method({IMPL_OPT})]"), SIG),
        format!("impl Reader {{ {hook} pub fn read(&self, point: Vec<u8>) -> Result<Vec<u8>, E> {{ loop {{}} }} }}"),
        // remote traits
        format!("#[uniffi::remote(Trait)] {}", opted(SIG)),
    ];
    cases.push(format!("#[uniffi::udl_remote(Trait)] {}", opted(SIG)));
    assert_all_rejected(&cases);
}

#[test]
fn rejects_traits_without_foreign_support_and_udl() {
    control();
    for export_args in [quote!(), quote!(rust), quote!(async_runtime = "tokio")] {
        assert!(
            prepare_with(&opted(SIG), export_args.clone(), false).is_err(),
            "{export_args}"
        );
    }
    assert!(prepare_with(&opted(SIG), with_foreign(), true).is_err());
}

#[test]
fn rejects_argument_lists_that_are_not_vec_u8_parameters() {
    let attr = |args: &str| {
        format!(
            r#"#[uniffi::method(owned_boundary(module = "crate::m", adopt = "a", args({args})))]"#
        )
    };
    let sig = "fn derive(&self, point: Vec<u8>, name: String, wide: Vec<u16>, opt: Option<Vec<u8>>, borrowed: &[u8], nested: Vec<Vec<u8>>, mine: my::Vec<u8>, boxed: Box<Vec<u8>>) -> Result<(), E>;";
    let cases: Vec<String> = [
        "",
        r#""nope""#,
        r#""name""#,
        r#""wide""#,
        r#""opt""#,
        r#""borrowed""#,
        r#""nested""#,
        r#""mine""#,
        r#""boxed""#,
        r#""point", "point""#,
        r#""point", "name""#,
        r#""self""#,
        r#""""#,
        r#""point; x""#,
        r#""po int""#,
        "point",
        "7",
        r#"point = "x""#,
    ]
    .iter()
    .map(|args| in_trait(&attr(args), sig))
    .collect();
    assert_all_rejected(&cases);
    // The control: the same signature with a valid list is accepted.
    assert!(prepare(&in_trait(&attr(r#""point""#), sig)).is_ok());
}

#[test]
fn rejects_unknown_missing_duplicate_and_malformed_trait_keys() {
    let wrap = |opt: &str| in_trait(&format!("#[uniffi::method({opt})]"), SIG);
    assert_all_rejected(&[
        wrap("owned_boundary"),
        wrap("owned_boundary()"),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "a")"#),
        wrap(r#"owned_boundary(module = "crate::m", args("point"))"#),
        wrap(r#"owned_boundary(adopt = "a", args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "a", lower = "f", args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", lower = "f", args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "a", args("point"), extra = "x")"#),
        wrap(
            r#"owned_boundary(module = "crate::m", module = "crate::n", adopt = "a", args("point"))"#,
        ),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "a", adopt = "b", args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "a", args("point"), args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt, args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = a, args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = 7, args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "a", args = "point")"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "a", args)"#),
        wrap(r#"owned_boundary(module = "", adopt = "a", args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m::<T>", adopt = "a", args("point"))"#),
        wrap(r#"owned_boundary(module = "<X as Y>::m", adopt = "a", args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "", args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "a::b", args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "a()", args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "fn", args("point"))"#),
        wrap(r#"owned_boundary(module = "crate::m", adopt = "1a", args("point"))"#),
    ]);
}

#[test]
fn rejects_cfg_attr_at_any_nesting_for_the_trait_form() {
    let hook = format!("uniffi::method({OPT})");
    assert_all_rejected(&[
        in_trait(&format!("#[cfg_attr(any(), {hook})]"), SIG),
        in_trait(&format!("#[cfg_attr(all(), {hook})]"), SIG),
        in_trait(&format!("#[cfg_attr(any(), cfg_attr(all(), {hook}))]"), SIG),
        in_trait(&format!("#[cfg_attr(all(), other, {hook})]"), SIG),
        in_trait(
            &format!("#[uniffi::method] #[cfg_attr(all(), {hook})]"),
            SIG,
        ),
        // An aliased method path (`use uniffi::method as m`)
        // is still the option, whatever the outer path or the predicate.
        in_trait(&format!("#[cfg_attr(any(), m({OPT}))]"), SIG),
        in_trait(
            &format!("#[cfg_attr(any(), cfg_attr(any(), m({OPT})))]"),
            SIG,
        ),
    ]);
}

#[test]
fn rejects_a_cfg_attr_that_cannot_be_parsed_but_still_names_the_option() {
    // A cfg_attr whose contents are not a
    // list of meta items used to be searched only at the start of each
    // comma-separated segment, so an inactive one could drop the opt-in
    // silently. The option name is now found anywhere in the tokens.
    let garbled = format!("uniffi::method({OPT}), 1 + 2");
    let garbled_impl = format!("uniffi::method({IMPL_OPT}), 1 + 2");
    assert_all_rejected(&[
        in_trait(&format!("#[cfg_attr(any(), {garbled})]"), SIG),
        in_trait(&format!("#[cfg_attr(feature = \"x\", {garbled})]"), SIG),
    ]);
    let impl_source = format!(
        "impl Reader {{ #[cfg_attr(any(), {garbled_impl})] pub fn read(&self) -> Result<Vec<u8>, E> {{ loop {{}} }} }}"
    );
    let mut item: Item = syn::parse_str(&impl_source).unwrap();
    assert!(consume(&mut item, quote!(), false).is_err());
    control();
    // A garbled cfg_attr that never names the option is none of our business.
    let mut other: Item =
        syn::parse_str(&in_trait("#[cfg_attr(any(), derive(X), 1 + 2)]", SIG)).unwrap();
    assert!(consume(&mut other, with_foreign(), false).is_ok());
}

#[test]
fn rejects_non_result_returns_on_hooked_trait_methods() {
    let cases: Vec<String> = [
        "",
        "-> Vec<u8>",
        "-> u8",
        "-> Option<Vec<u8>>",
        "-> Result<Vec<u8>>",
        "-> Result<Vec<u8>, E, F>",
        "-> my::Result<Vec<u8>, E>",
        "-> Self::Result<Vec<u8>, E>",
        "-> <X as T>::Result<Vec<u8>, E>",
        "-> impl Into<Result<(), E>>",
    ]
    .into_iter()
    .map(|ret| opted(&format!("fn derive(&self, point: Vec<u8>) {ret};")))
    .collect();
    assert_all_rejected(&cases);
    for ok in [
        "-> Result<(), E>",
        "-> Result<Vec<u8>, CoreError>",
        "-> std::result::Result<FaceResult, E>",
    ] {
        assert!(
            prepare(&opted(&format!("fn derive(&self, point: Vec<u8>) {ok};"))).is_ok(),
            "{ok}"
        );
    }
}

#[test]
fn rejects_duplicates_and_second_method_attributes_for_the_trait_form() {
    let second = r#"owned_boundary(module = "crate::m", adopt = "b", args("point"))"#;
    assert_all_rejected(&[
        in_trait(&format!("#[uniffi::method({OPT}, {second})]"), SIG),
        in_trait(
            &format!("#[uniffi::method({OPT})] #[uniffi::method({second})]"),
            SIG,
        ),
        in_trait(&format!("#[uniffi::method({OPT})] #[uniffi::method]"), SIG),
        in_trait(&format!("#[uniffi::method] #[uniffi::method({OPT})]"), SIG),
        in_trait(
            &format!("#[uniffi::method({OPT})] #[uniffi::method(name = \"x\")]"),
            SIG,
        ),
        in_trait(
            &format!("#[uniffi::method(name = \"x\")] #[uniffi::method({OPT})]"),
            SIG,
        ),
    ]);
}

#[test]
fn rejects_remote_and_standalone_use_of_the_trait_form() {
    control();
    assert!(reject_remote_input(opted(SIG).parse().unwrap()).is_err());
    assert!(reject_unconsumed(quote!(owned_boundary(
        module = "crate::m",
        adopt = "a",
        args("point")
    )))
    .is_err());
    assert!(reject_unconsumed(quote!(
        name = "stock",
        owned_boundary(module = "a", adopt = "b", args("c"))
    ))
    .is_err());
}

// ---- emission --------------------------------------------------------------

/// Run both consumers and the callback-interface generator the way
/// `expand_export` does, for the first trait in `source`.
fn expand_with(source: &str, tweak: impl FnOnce(&mut FnSignature)) -> syn::Result<String> {
    let (item, frl, owned) = prepare(source)?;
    let Item::Trait(tr) = item else {
        panic!("trait expected")
    };
    let mut items = Vec::new();
    for (index, member) in tr.items.iter().enumerate() {
        let syn::TraitItem::Fn(method) = member else {
            continue;
        };
        let mut sig = FnSignature::new_trait_method(
            tr.ident.clone(),
            method.sig.clone(),
            ExportFnArgs::default(),
            u32::try_from(index).unwrap(),
            String::new(),
        )?;
        for (name, path) in &frl {
            if *name == sig.ident {
                sig.foreign_return_lift = Some(path.clone());
            }
        }
        for (name, policy) in &owned.args {
            if *name == sig.ident {
                sig.owned_args = Some(policy.clone());
            }
        }
        items.push(ImplItem::Method(sig));
    }
    if let Some(ImplItem::Method(first)) = items.first_mut() {
        tweak(first);
    }
    trait_impl("demo_core", &tr.ident, &items, false).map(|t| t.to_string())
}

fn expand(source: &str) -> String {
    expand_with(source, |_| {}).expect("source must consume and expand")
}

/// The generated method body, from `fn derive (` to the `Drop` impl.
fn method_text(expansion: &str) -> &str {
    let start = expansion.find("fn derive (").expect("method present");
    let end = expansion
        .find("impl :: std :: ops :: Drop")
        .expect("drop impl");
    &expansion[start..end]
}

const PLAIN: &str = "pub trait Prov: Send + Sync { fn derive(&self, point: Vec<u8>, other: String) -> Result<Vec<u8>, CoreError>; }";
const MULTI_SIG: &str = "fn derive(&self, key_id: Vec<u8>, other: String, expected: Vec<u8>, point: Vec<u8>) -> Result<Vec<u8>, CoreError>;";

fn multi(args: &str) -> String {
    in_trait(
        &format!(
            r#"#[uniffi::method(owned_boundary(module = "crate::ffi::sensitive_buffer", adopt = "secret_arg", args({args})))]"#
        ),
        MULTI_SIG,
    )
}

fn position(haystack: &str, needle: &str) -> usize {
    haystack
        .find(needle)
        .unwrap_or_else(|| panic!("missing `{needle}` in {haystack}"))
}

fn count_ident(stream: TokenStream, name: &str) -> usize {
    stream
        .into_iter()
        .map(|token| match token {
            TokenTree::Ident(ident) => usize::from(ident == name),
            TokenTree::Group(group) => count_ident(group.stream(), name),
            _ => 0,
        })
        .sum()
}

/// Today's callback method for `PLAIN`, captured from the unmodified vendored
/// generator before this patch changed it.
const STOCK_GOLDEN_METHOD: &str = "fn derive (& self , point : Vec < u8 > , other : String) -> Result < Vec < u8 > , CoreError > { let vtable = UNIFFI_TRAIT_CELL_PROV . get () ; let mut uniffi_call_status : :: uniffi :: RustCallStatus = :: std :: default :: Default :: default () ; let mut uniffi_return_value : < Result < Vec < u8 > , CoreError > as :: uniffi :: LiftReturn < crate :: UniFfiTag >> :: ReturnType = :: uniffi :: FfiDefault :: ffi_default () ; (vtable . derive) (self . handle , < Vec < u8 > as :: uniffi :: Lower < crate :: UniFfiTag >> :: lower (point) , < String as :: uniffi :: Lower < crate :: UniFfiTag >> :: lower (other) , & mut uniffi_return_value , & mut uniffi_call_status) ; < Result < Vec < u8 > , CoreError > as :: uniffi :: LiftReturn < crate :: UniFfiTag >> :: lift_foreign_return (uniffi_return_value , uniffi_call_status) } } ";

#[test]
fn no_hook_callback_method_equals_the_frozen_stock_golden() {
    assert_eq!(method_text(&expand(PLAIN)), STOCK_GOLDEN_METHOD);
}

#[test]
fn adoption_precedes_the_vtable_lookup_and_every_lower() {
    let m = expand(&opted(SIG));
    let method = method_text(&m);
    let adopt = position(method, &format!("{ADOPT} (point)"));
    let lower = position(method, ". lower ()");
    let lookup = position(method, "let vtable");
    let call = position(method, "(vtable . derive)");
    assert!(
        adopt < lower && lower < lookup && lookup < call,
        "adopt {adopt}, lower {lower}, lookup {lookup}, call {call}: {method}"
    );
}

#[test]
fn opted_arguments_have_no_stock_lower_and_the_others_keep_theirs_in_the_call() {
    let m = expand(&opted(SIG));
    let method = method_text(&m);
    let stock_point = ":: uniffi :: Lower < crate :: UniFfiTag >> :: lower (point)";
    let stock_other = ":: uniffi :: Lower < crate :: UniFfiTag >> :: lower (other)";
    assert!(!method.contains(stock_point), "{method}");
    assert_eq!(method.matches(stock_other).count(), 1, "{method}");
    // The stock lower of a plain argument sits inside the call expression,
    // after the last fallible step (the refusal mapping).
    let call = position(method, "(vtable . derive)");
    let refusal = method.rfind("handle_callback_unexpected_error").unwrap();
    assert!(
        refusal < call && call < position(method, stock_other),
        "{method}"
    );
    assert_eq!(method.matches("into_raw ()").count(), 1, "{method}");
    // The stock expansion has the stock lower of the argument.
    assert!(method_text(&expand(PLAIN)).contains(stock_point));
}

#[test]
fn lowers_follow_declaration_order_and_every_opted_argument_is_covered() {
    for list in [
        r#""key_id", "expected", "point""#,
        r#""point", "expected", "key_id""#,
    ] {
        let m = expand(&multi(list));
        let method = method_text(&m);
        let at = |n: &str| position(method, &format!("match uniffi_pending_{n} . lower ()"));
        assert!(
            at("key_id") < at("expected") && at("expected") < at("point"),
            "{list}: {method}"
        );
        // Every adoption precedes the first lowering, and a lowered buffer
        // is given away only inside the final call expression.
        let first_lower = position(method, ". lower ()");
        for n in ["key_id", "expected", "point"] {
            assert!(
                position(method, &format!("{ADOPT} ({n})")) < first_lower,
                "{list}: {n} must be adopted before any lowering: {method}"
            );
        }
        assert!(
            position(method, "into_raw ()") > position(method, "(vtable . derive)"),
            "{list}: into_raw before the call: {method}"
        );
        assert_eq!(method.matches("into_raw ()").count(), 3, "{list}");
        assert_eq!(
            method.matches("handle_callback_unexpected_error").count(),
            3,
            "{list}"
        );
        for n in ["key_id", "expected", "point"] {
            assert!(method.contains(&format!("{ADOPT} ({n})")), "{list}: {n}");
        }
    }
    // A strict subset leaves the others stock.
    let m = expand(&multi(r#""point""#));
    let method = method_text(&m);
    assert_eq!(method.matches("into_raw ()").count(), 1);
    assert!(method.contains(":: lower (key_id)") && method.contains(":: lower (expected)"));
}

#[test]
fn a_refused_lower_maps_to_the_unexpected_callback_error_without_a_panic_path() {
    let m = expand(&opted(SIG));
    let method = method_text(&m);
    assert!(method.contains(
        "< Result < Vec < u8 > , CoreError > as :: uniffi :: LiftReturn < crate :: UniFfiTag >> :: handle_callback_unexpected_error"
    ));
    assert!(method.contains("return"));
    // `method_text` ends with the closing brace of its `impl` block.
    let stream: TokenStream = format!("impl X {{ {method}").parse().unwrap();
    for banned in [
        "panic",
        "unwrap",
        "expect",
        "unreachable",
        "todo",
        "unimplemented",
    ] {
        assert_eq!(count_ident(stream.clone(), banned), 0, "{banned}");
    }
}

#[test]
fn opted_expansion_has_no_unsafe_token_beyond_the_stock_expansion() {
    let stock = expand(PLAIN);
    let opted = expand(&opted(SIG));
    assert_ne!(
        stock, opted,
        "the hook must be applied, or this test proves nothing"
    );
    let stock_unsafe = count_ident(stock.parse().unwrap(), "unsafe");
    assert!(
        stock_unsafe >= 1,
        "the control must see the stock `unsafe(no_mangle)`"
    );
    assert_eq!(count_ident(opted.parse().unwrap(), "unsafe"), stock_unsafe);
}

#[test]
fn opting_in_changes_only_the_method_body() {
    let stock = expand(PLAIN);
    let opted = expand(&opted(SIG));
    assert_ne!(stock, opted);
    let split = |s: &str| {
        let start = s.find("fn derive (").unwrap();
        let end = s.find("impl :: std :: ops :: Drop").unwrap();
        (s[..start].to_owned(), s[end..].to_owned())
    };
    assert_eq!(
        split(&stock),
        split(&opted),
        "vtable, init and drop must be untouched"
    );
}

#[test]
fn inbound_scaffolding_and_metadata_ignore_owned_args() {
    let build = |opt: bool| {
        let source = if opt {
            opted(SIG)
        } else {
            in_trait("#[uniffi::method]", SIG)
        };
        let (item, _, owned) = prepare(&source).unwrap();
        let Item::Trait(tr) = item else { panic!() };
        let syn::TraitItem::Fn(method) = tr.items.into_iter().next().unwrap() else {
            panic!()
        };
        let mut sig = FnSignature::new_trait_method(
            tr.ident,
            method.sig,
            ExportFnArgs::default(),
            0,
            String::new(),
        )
        .unwrap();
        if opt {
            sig.owned_args = owned.args.into_iter().next().map(|(_, p)| p);
            assert!(sig.owned_args.is_some());
        }
        let scaffolding = gen_ffi_function(&sig, None, false, None).map(|t| t.to_string());
        (
            scaffolding.map_err(|e| e.to_string()),
            sig.metadata_expr().unwrap().to_string(),
        )
    };
    assert_eq!(build(false), build(true));
}

#[test]
fn emission_refuses_async_methods_and_unknown_arguments() {
    let async_sig = "async fn derive(&self, point: Vec<u8>) -> Result<Vec<u8>, E>;";
    let source = in_trait("#[uniffi::method]", async_sig);
    let owned = |args: &[&str]| {
        let attr = format!(
            r#"#[uniffi::method(owned_boundary(module = "crate::m", adopt = "a", args({})))]"#,
            args.iter()
                .map(|a| format!("{a:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        prepare(&in_trait(&attr, SIG)).unwrap().2.args.remove(0).1
    };
    // A policy attached to an async method, or naming a parameter that does
    // not exist, is refused at emission even though the parser never builds it.
    assert!(expand_with(&source, |sig| sig.owned_args = Some(owned(&["point"]))).is_err());
    let mut bogus = owned(&["point"]);
    bogus.args = vec![syn::parse_quote!(nope)];
    assert!(expand_with(&opted(SIG), |sig| sig.owned_args = Some(bogus)).is_err());
}
