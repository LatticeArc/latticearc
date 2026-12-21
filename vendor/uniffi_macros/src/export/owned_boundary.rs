/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

//! Implementation-only opt-in for caller-owned lowering of a synchronous
//! method's `Result<Vec<u8>, _>` return: `owned_boundary(module = "<path>",
//! lower = "<ident>")`.

use super::attributes::ExportTraitArgs;
use proc_macro2::{Ident, TokenStream, TokenTree};
use quote::{quote, ToTokens};
use syn::{
    parse::Parser, punctuated::Punctuated, visit_mut::VisitMut, Attribute, Expr, GenericArgument,
    Item, Lit, Meta, Path, PathArguments, PathSegment, ReturnType, Token, Type,
};

const OPTION: &str = "owned_boundary";

/// The callback-argument form: adopt each named `Vec<u8>` argument into a
/// wiping guard, lower it exactly and hand the raw buffer to the foreign
/// callee. Implementation-only; never part of metadata or public types.
#[derive(Clone)]
pub(crate) struct OwnedArgs {
    /// Full path of the adopting function (`<module>::<adopt>`).
    pub(crate) adopt: Path,
    /// The opted parameter names, in declaration order.
    pub(crate) args: Vec<Ident>,
}

/// What `consume` removed from one exported item.
#[derive(Default)]
pub(crate) struct Consumed {
    /// Return lowers of `impl` methods.
    pub(crate) lowers: Vec<(Ident, Path)>,
    /// Argument lowers of callback trait methods.
    pub(crate) args: Vec<(Ident, OwnedArgs)>,
}
const CONTEXT_ERROR: &str =
    "owned_boundary requires an unconditional synchronous method with a `self` receiver \
    returning Result<Vec<u8>, _> in a `uniffi::export` inherent impl block";
const TRAIT_CONTEXT_ERROR: &str =
    "owned_boundary(adopt, args) requires an unconditional synchronous method with a \
    `self` receiver returning Result<_, _> of a foreign-implemented `uniffi::export` \
    trait, and names only distinct `Vec<u8>` parameters";
const KEYS_ERROR: &str =
    "owned_boundary takes exactly `module` and `lower`, or `module`, `adopt` and \
    `args(\"<param>\", ..)`, each once";

// The scanning helpers below mirror `foreign_return_lift` on purpose: that
// module stays untouched, and each opt-in answers only for its own option name.
fn contains_option(tokens: TokenStream) -> bool {
    let mut start = true;
    for token in tokens {
        if start && matches!(&token, TokenTree::Ident(ident) if ident == OPTION) {
            return true;
        }
        start = matches!(token, TokenTree::Punct(punct) if punct.as_char() == ',');
    }
    false
}

fn mentions_option(tokens: TokenStream) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Ident(ident) => ident == OPTION,
        TokenTree::Group(group) => mentions_option(group.stream()),
        _ => false,
    })
}

fn conditional_option(meta: &Meta) -> bool {
    let Meta::List(list) = meta else { return false };
    if list.path.is_ident("cfg_attr") {
        if let Ok(nested) =
            Punctuated::<Meta, Token![,]>::parse_terminated.parse2(list.tokens.clone())
        {
            // The nested attribute's own path proves nothing: `use uniffi::method as
            // m` makes `m(owned_boundary(..))` the same option. Look for the
            // option name anywhere inside every nested item.
            return nested
                .iter()
                .skip(1)
                .any(|item| conditional_option(item) || mentions_option(item.to_token_stream()));
        }
        // Not a list of meta items: do not trust the segment scan, look for the
        // option name anywhere in the tokens (an inactive cfg_attr must not
        // drop the opt-in silently).
        return mentions_option(list.tokens.clone());
    }
    uniffi_path(&list.path) && contains_option(list.tokens.clone())
}

fn uniffi_path(path: &Path) -> bool {
    path.segments.first().is_some_and(|s| s.ident == "uniffi")
}

fn uniffi_attribute(attr: &Attribute) -> bool {
    uniffi_path(attr.path())
}

fn has_option(attr: &Attribute) -> bool {
    match &attr.meta {
        Meta::List(list) => contains_option(list.tokens.clone()),
        _ => false,
    }
}

// Check every visible cfg_attr, including inactive and recursively nested
// lists. Active attributes rustc already expanded take the ordinary checks.
#[derive(Default)]
struct Scan {
    found: bool,
    error: Option<syn::Error>,
}

impl VisitMut for Scan {
    fn visit_attribute_mut(&mut self, attr: &mut Attribute) {
        if attr.path().is_ident("cfg_attr") && conditional_option(&attr.meta) {
            self.error = Some(syn::Error::new_spanned(attr, CONTEXT_ERROR));
        } else if uniffi_attribute(attr) && has_option(attr) {
            self.found = true;
        }
    }
}

fn is_remote(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "remote" || s.ident == "udl_remote")
    })
}

/// `Vec` or a `std`/`alloc` qualified `Vec`, with exactly one `u8` argument.
fn is_vec_u8(ty: &Type) -> bool {
    let Type::Path(ty) = ty else { return false };
    if ty.qself.is_some() || !named(&ty.path, "Vec", &["std", "alloc"], "vec") {
        return false;
    }
    let Some(PathSegment {
        arguments: PathArguments::AngleBracketed(args),
        ..
    }) = ty.path.segments.last()
    else {
        return false;
    };
    matches!(
        args.args.iter().collect::<Vec<_>>().as_slice(),
        [GenericArgument::Type(Type::Path(u))] if u.qself.is_none() && u.path.is_ident("u8")
    )
}

/// `name` alone, or `<root>::<module>::name` for one of the roots.
fn named(path: &Path, name: &str, roots: &[&str], module: &str) -> bool {
    let idents: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let bare = matches!(idents.as_slice(), [_]) && path.leading_colon.is_none();
    let qualified = matches!(
        idents.as_slice(),
        [root, middle, _] if roots.contains(&root.as_str()) && middle == module
    );
    (bare || qualified) && idents.last().is_some_and(|last| last == name)
}

/// Syntactic only: the first type argument of exactly `Result<T, E>`.
fn result_ok_type(output: &ReturnType) -> Option<&Type> {
    let ReturnType::Type(_, ty) = output else {
        return None;
    };
    let Type::Path(ty) = &**ty else { return None };
    if ty.qself.is_some() || !named(&ty.path, "Result", &["std", "core"], "result") {
        return None;
    }
    let Some(PathSegment {
        arguments: PathArguments::AngleBracketed(args),
        ..
    }) = ty.path.segments.last()
    else {
        return None;
    };
    match args.args.iter().collect::<Vec<_>>().as_slice() {
        [GenericArgument::Type(ok), GenericArgument::Type(_)] => Some(ok),
        _ => None,
    }
}

/// Syntactic only: exactly `Result<Vec<u8>, E>`. Nothing else may opt in.
fn returns_result_vec_u8(output: &ReturnType) -> bool {
    result_ok_type(output).is_some_and(is_vec_u8)
}

fn string_value(meta: &Meta) -> syn::Result<(&Ident, syn::LitStr)> {
    let Meta::NameValue(value) = meta else {
        return Err(syn::Error::new_spanned(meta, KEYS_ERROR));
    };
    let (Some(key), Expr::Lit(literal)) = (value.path.get_ident(), &value.value) else {
        return Err(syn::Error::new_spanned(meta, KEYS_ERROR));
    };
    let Lit::Str(text) = &literal.lit else {
        return Err(syn::Error::new_spanned(meta, KEYS_ERROR));
    };
    Ok((key, text.clone()))
}

/// The keys of one `owned_boundary(..)` option, before the form is known.
#[derive(Default)]
struct Keys {
    module: Option<syn::LitStr>,
    lower: Option<syn::LitStr>,
    adopt: Option<syn::LitStr>,
    args: Option<Vec<syn::LitStr>>,
}

fn parse_keys(option: &Meta) -> syn::Result<Keys> {
    let Meta::List(list) = option else {
        return Err(syn::Error::new_spanned(option, KEYS_ERROR));
    };
    let entries = Punctuated::<Meta, Token![,]>::parse_terminated.parse2(list.tokens.clone())?;
    let mut keys = Keys::default();
    for entry in &entries {
        if let Meta::List(nested) = entry {
            if !nested.path.is_ident("args") {
                return Err(syn::Error::new_spanned(entry, KEYS_ERROR));
            }
            let names = Punctuated::<syn::LitStr, Token![,]>::parse_terminated
                .parse2(nested.tokens.clone())?;
            if keys.args.replace(names.into_iter().collect()).is_some() {
                return Err(syn::Error::new_spanned(entry, KEYS_ERROR));
            }
            continue;
        }
        let (key, text) = string_value(entry)?;
        let slot = if key == "module" {
            &mut keys.module
        } else if key == "lower" {
            &mut keys.lower
        } else if key == "adopt" {
            &mut keys.adopt
        } else {
            return Err(syn::Error::new_spanned(entry, KEYS_ERROR));
        };
        if slot.replace(text).is_some() {
            return Err(syn::Error::new_spanned(entry, KEYS_ERROR));
        }
    }
    Ok(keys)
}

/// `<module>::<name>` as one path; `module` must be a plain path and `name`
/// one identifier.
fn function_path(module: &syn::LitStr, name: &syn::LitStr) -> syn::Result<Path> {
    let mut path: Path = module.parse()?;
    if path
        .segments
        .iter()
        .any(|segment| !segment.arguments.is_none())
    {
        return Err(syn::Error::new_spanned(module, KEYS_ERROR));
    }
    let name: Ident = name.parse()?;
    path.segments.push(PathSegment::from(name));
    Ok(path)
}

/// Parse the `impl`-method form `owned_boundary(module = "<path>", lower =
/// "<ident>")` into the full path of the lowering function.
fn parse_option(option: &Meta) -> syn::Result<Path> {
    let keys = parse_keys(option)?;
    let (Some(module), Some(lower), None, None) =
        (&keys.module, &keys.lower, &keys.adopt, &keys.args)
    else {
        return Err(syn::Error::new_spanned(option, KEYS_ERROR));
    };
    function_path(module, lower)
}

/// Parse the trait-method form `owned_boundary(module = "<path>", adopt =
/// "<ident>", args("<param>", ..))` against the method's own parameters.
fn parse_trait_option(option: &Meta, sig: &syn::Signature) -> syn::Result<OwnedArgs> {
    let keys = parse_keys(option)?;
    let (Some(module), Some(adopt), Some(names), None) =
        (&keys.module, &keys.adopt, &keys.args, &keys.lower)
    else {
        return Err(syn::Error::new_spanned(option, KEYS_ERROR));
    };
    let adopt = function_path(module, adopt)?;
    let mut wanted = Vec::new();
    for name in names {
        let name: Ident = name.parse()?;
        if wanted.contains(&name) {
            return Err(syn::Error::new_spanned(option, KEYS_ERROR));
        }
        wanted.push(name);
    }
    if wanted.is_empty() {
        return Err(syn::Error::new_spanned(option, KEYS_ERROR));
    }
    // Declaration order is the order in which the generated method lowers.
    let mut args = Vec::new();
    for input in &sig.inputs {
        let syn::FnArg::Typed(typed) = input else {
            continue;
        };
        let syn::Pat::Ident(pat) = &*typed.pat else {
            continue;
        };
        if wanted.contains(&pat.ident) {
            if !is_vec_u8(&typed.ty) {
                return Err(syn::Error::new_spanned(&typed.ty, TRAIT_CONTEXT_ERROR));
            }
            args.push(pat.ident.clone());
        }
    }
    if args.len() != wanted.len() {
        return Err(syn::Error::new_spanned(option, KEYS_ERROR));
    }
    Ok(OwnedArgs { adopt, args })
}

/// Which attribute of a method carries the option, checked identically for
/// both forms: exactly one `uniffi::method` attribute, which holds it once.
fn single_method_attribute(attrs: &[Attribute]) -> bool {
    let hook_count = attrs
        .iter()
        .filter(|a| uniffi_attribute(a) && has_option(a))
        .count();
    // Stock method-attribute parsing replaces previous arguments. Do not
    // allow any second method/constructor attribute to reset an opt-in.
    let method_attributes = attrs
        .iter()
        .filter(|a| {
            a.path().is_ident("uniffi")
                || (uniffi_attribute(a)
                    && a.path()
                        .segments
                        .last()
                        .is_some_and(|s| s.ident == "method" || s.ident == "constructor"))
        })
        .count();
    hook_count == 1 && method_attributes == 1
}

/// Remove the option from the method attribute that holds it and hand its
/// parsed form to `parse`. Other stock options stay, in order.
fn take_option<T>(
    attrs: &mut [Attribute],
    error: &str,
    parse: impl Fn(&Meta) -> syn::Result<T>,
) -> syn::Result<Option<T>> {
    let mut taken = None;
    for attr in attrs {
        if !uniffi_attribute(attr) || !has_option(attr) {
            continue;
        }
        if attr.path().segments.len() != 2
            || !attr
                .path()
                .segments
                .last()
                .is_some_and(|s| s.ident == "method")
        {
            return Err(syn::Error::new_spanned(&*attr, error));
        }
        let options = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)?;
        let mut remaining = Vec::new();
        for option in options {
            if option.path().is_ident(OPTION) {
                if taken.is_some() {
                    return Err(syn::Error::new_spanned(option, "duplicate owned_boundary"));
                }
                taken = Some(parse(&option)?);
            } else {
                remaining.push(option);
            }
        }
        if taken.is_none() {
            return Err(syn::Error::new_spanned(&*attr, error));
        }
        attr.meta = if remaining.is_empty() {
            Meta::Path(syn::parse_quote!(uniffi::method))
        } else {
            syn::parse2(quote!(uniffi::method(#(#remaining),*)))?
        };
    }
    Ok(taken)
}

fn consume_impl(imp: &mut syn::ItemImpl) -> syn::Result<Vec<(Ident, Path)>> {
    if imp.trait_.is_some() || is_remote(&imp.attrs) {
        return Err(syn::Error::new_spanned(imp, CONTEXT_ERROR));
    }
    let mut hooks = Vec::new();
    for member in &mut imp.items {
        let syn::ImplItem::Fn(method) = member else {
            continue;
        };
        if !method
            .attrs
            .iter()
            .any(|a| uniffi_attribute(a) && has_option(a))
        {
            continue;
        }
        if !single_method_attribute(&method.attrs)
            || method.sig.asyncness.is_some()
            || method.sig.receiver().is_none()
            || !returns_result_vec_u8(&method.sig.output)
        {
            return Err(syn::Error::new_spanned(&*method, CONTEXT_ERROR));
        }
        if let Some(path) = take_option(&mut method.attrs, CONTEXT_ERROR, parse_option)? {
            hooks.push((method.sig.ident.clone(), path));
        }
    }
    Ok(hooks)
}

fn consume_trait(
    tr: &mut syn::ItemTrait,
    export_args: TokenStream,
) -> syn::Result<Vec<(Ident, OwnedArgs)>> {
    let args: ExportTraitArgs = syn::parse2(export_args)?;
    let foreign =
        args.foreign.is_some() || args.with_foreign.is_some() || args.callback_interface.is_some();
    if !foreign || is_remote(&tr.attrs) {
        return Err(syn::Error::new_spanned(tr, TRAIT_CONTEXT_ERROR));
    }
    let mut hooks = Vec::new();
    for member in &mut tr.items {
        let syn::TraitItem::Fn(method) = member else {
            continue;
        };
        if !method
            .attrs
            .iter()
            .any(|a| uniffi_attribute(a) && has_option(a))
        {
            continue;
        }
        if !single_method_attribute(&method.attrs)
            || method.sig.asyncness.is_some()
            || method.sig.receiver().is_none()
            || result_ok_type(&method.sig.output).is_none()
        {
            return Err(syn::Error::new_spanned(&*method, TRAIT_CONTEXT_ERROR));
        }
        let sig = method.sig.clone();
        let policy = take_option(&mut method.attrs, TRAIT_CONTEXT_ERROR, |option| {
            parse_trait_option(option, &sig)
        })?;
        if let Some(policy) = policy {
            hooks.push((method.sig.ident.clone(), policy));
        }
    }
    Ok(hooks)
}

/// Consume hooks before re-emitting the input; retain parsed policies
/// separately from all public signature and metadata fields. No-hook input is
/// untouched.
pub(crate) fn consume(
    item: &mut Item,
    export_args: TokenStream,
    udl_mode: bool,
) -> syn::Result<Consumed> {
    let mut scan = Scan::default();
    scan.visit_item_mut(item);
    if let Some(error) = scan.error {
        return Err(error);
    }
    if !scan.found {
        return Ok(Consumed::default());
    }
    if udl_mode {
        return Err(syn::Error::new_spanned(item, CONTEXT_ERROR));
    }
    let consumed = match item {
        Item::Impl(imp) => Consumed {
            lowers: consume_impl(imp)?,
            args: Vec::new(),
        },
        Item::Trait(tr) => Consumed {
            lowers: Vec::new(),
            args: consume_trait(tr, export_args)?,
        },
        _ => return Err(syn::Error::new_spanned(item, CONTEXT_ERROR)),
    };
    // Any option outside an ordinary method is unsupported, never ignored.
    let mut remaining = Scan::default();
    remaining.visit_item_mut(item);
    if remaining.found {
        return Err(syn::Error::new_spanned(item, CONTEXT_ERROR));
    }
    Ok(consumed)
}

/// Standalone method/constructor expansion cannot silently accept an opt-in.
/// Other stock options remain no-ops, preserving the existing editor behavior.
pub(crate) fn reject_unconsumed(args: TokenStream) -> syn::Result<()> {
    if contains_option(args.clone()) {
        return Err(syn::Error::new_spanned(args, CONTEXT_ERROR));
    }
    Ok(())
}

pub(crate) fn reject_remote_input(input: TokenStream) -> syn::Result<()> {
    let mut item: Item = syn::parse2(input)?;
    let mut scan = Scan::default();
    scan.visit_item_mut(&mut item);
    if let Some(error) = scan.error {
        return Err(error);
    }
    if scan.found {
        return Err(syn::Error::new_spanned(item, CONTEXT_ERROR));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        export::{attributes::ExportFnArgs, scaffolding::gen_ffi_function},
        ffiops,
        fnsig::FnSignature,
    };
    use proc_macro2::TokenTree;
    use quote::{quote, ToTokens};

    const OPT: &str =
        r#"owned_boundary(module = "crate::ffi::sensitive_buffer", lower = "plaintext_bytes")"#;
    const SIG: &str = "pub fn read(&self, off: u64) -> Result<Vec<u8>, CoreError> { loop {} }";
    const PATH: &str = "crate :: ffi :: sensitive_buffer :: plaintext_bytes";

    /// Today's expansion of `SIG` with no hook, captured from the unmodified
    /// vendored scaffolding before this patch changed it.
    const STOCK_GOLDEN: &str = r#"# [doc (hidden)] # [unsafe (no_mangle)] pub extern "C" fn uniffi_uniffi_macros_fn_method_reader_read (uniffi_self_lowered : < < Reader as :: uniffi :: LiftRef < crate :: UniFfiTag >> :: LiftType as :: uniffi :: Lift < crate :: UniFfiTag >> :: FfiType , off : < u64 as :: uniffi :: Lift < crate :: UniFfiTag >> :: FfiType , call_status : & mut :: uniffi :: RustCallStatus ,) -> < Result < Vec < u8 > , CoreError > as :: uniffi :: LowerReturn < crate :: UniFfiTag >> :: ReturnType { :: uniffi :: deps :: trace ! ("calling: {}" , "uniffi_uniffi_macros_fn_method_reader_read") ; let uniffi_lift_args = move || :: std :: result :: Result :: Ok ((match < < Reader as :: uniffi :: LiftRef < crate :: UniFfiTag >> :: LiftType as :: uniffi :: Lift < crate :: UniFfiTag >> :: try_lift (uniffi_self_lowered) { :: std :: result :: Result :: Ok (v) => v , :: std :: result :: Result :: Err (e) => { return :: std :: result :: Result :: Err (("self" , e)) ; } } , match < u64 as :: uniffi :: Lift < crate :: UniFfiTag >> :: try_lift (off) { :: std :: result :: Result :: Ok (v) => v , :: std :: result :: Result :: Err (e) => { return :: std :: result :: Result :: Err (("off" , e)) } } ,)) ; :: uniffi :: rust_call (call_status , || { let result = match uniffi_lift_args () { :: std :: result :: Result :: Ok (uniffi_args) => { :: uniffi :: deps :: trace ! ("lift_args success: {}" , "uniffi_uniffi_macros_fn_method_reader_read") ; let uniffi_result = uniffi_args . 0. read (uniffi_args . 1) ; :: uniffi :: deps :: trace ! ("call success: {}" , "uniffi_uniffi_macros_fn_method_reader_read") ; let uniffi_lowered_return = < Result < Vec < u8 > , CoreError > as :: uniffi :: LowerReturn < crate :: UniFfiTag >> :: lower_return (uniffi_result) ; :: uniffi :: deps :: trace ! ("lower_return success: {}" , "uniffi_uniffi_macros_fn_method_reader_read") ; uniffi_lowered_return } :: std :: result :: Result :: Err ((arg_name , error)) => { :: uniffi :: deps :: trace ! ("lift_args error: {}" , "uniffi_uniffi_macros_fn_method_reader_read") ; < Result < Vec < u8 > , CoreError > as :: uniffi :: LowerReturn < crate :: UniFfiTag >> :: handle_failed_lift (:: uniffi :: LiftArgsError { arg_name , error }) } , } ; result }) }"#;

    fn prepare(source: &str, udl: bool) -> syn::Result<(Item, Vec<(Ident, Path)>)> {
        let mut item: Item = syn::parse_str(source)?;
        let hooks = consume(&mut item, quote!(), udl)?.lowers;
        Ok((item, hooks))
    }

    fn in_impl(attrs: &str, sig: &str) -> String {
        format!("impl Reader {{ {attrs} {sig} }}")
    }

    fn opted(sig: &str) -> String {
        in_impl(&format!("#[uniffi::method({OPT})]"), sig)
    }

    fn tokens(source: &str) -> String {
        syn::parse_str::<Item>(source)
            .unwrap()
            .to_token_stream()
            .to_string()
    }

    // ---- parser: accepted forms ------------------------------------------

    #[test]
    fn consumes_only_the_hook_and_records_the_method_and_path() {
        let (item, hooks) = prepare(&opted(SIG), false).unwrap();
        assert_eq!(hooks.len(), 1);
        assert_eq!(hooks[0].0, "read");
        assert_eq!(hooks[0].1.to_token_stream().to_string(), PATH);
        assert_eq!(
            item.to_token_stream().to_string(),
            tokens(&in_impl("#[uniffi::method]", SIG))
        );
    }

    #[test]
    fn keeps_every_other_method_option_in_order() {
        for (attrs, kept) in [
            (
                format!(r#"#[uniffi::method(name = "foreign", {OPT})]"#),
                r#"#[uniffi::method(name = "foreign")]"#,
            ),
            (
                format!(r#"#[uniffi::method({OPT}, name = "foreign")]"#),
                r#"#[uniffi::method(name = "foreign")]"#,
            ),
            (
                format!(r#"#[uniffi::method(name = "a", {OPT}, default(off = 1))]"#),
                r#"#[uniffi::method(name = "a", default(off = 1))]"#,
            ),
        ] {
            let (item, hooks) = prepare(&in_impl(&attrs, SIG), false).unwrap();
            assert_eq!(hooks.len(), 1, "{attrs}");
            assert_eq!(
                item.to_token_stream().to_string(),
                tokens(&in_impl(kept, SIG)),
                "{attrs}"
            );
        }
    }

    #[test]
    fn accepts_the_syntactic_return_forms_of_result_vec_u8() {
        for ret in [
            "Result<Vec<u8>, CoreError>",
            "std::result::Result<Vec<u8>, CoreError>",
            "::core::result::Result<::std::vec::Vec<u8>, CoreError>",
            "Result<alloc::vec::Vec<u8>, crate::error::CoreError>",
        ] {
            let sig = format!("pub fn read(&self) -> {ret} {{ loop {{}} }}");
            assert_eq!(prepare(&opted(&sig), false).unwrap().1.len(), 1, "{ret}");
        }
    }

    #[test]
    fn hooks_each_method_independently_and_leaves_plain_methods_alone() {
        let source = format!(
            r#"impl Reader {{
                #[uniffi::method({OPT})] pub fn one(&self) -> Result<Vec<u8>, E> {{ loop {{}} }}
                pub fn plain(&self) -> u8 {{ 0 }}
                #[uniffi::method(owned_boundary(module = "crate::m", lower = "other"))]
                pub fn two(&self) -> Result<Vec<u8>, E> {{ loop {{}} }}
            }}"#
        );
        let (_, hooks) = prepare(&source, false).unwrap();
        let names: Vec<_> = hooks
            .iter()
            .map(|(n, p)| (n.to_string(), p.to_token_stream().to_string()))
            .collect();
        assert_eq!(
            names,
            vec![
                ("one".to_string(), PATH.to_string()),
                ("two".to_string(), "crate :: m :: other".to_string()),
            ]
        );
    }

    #[test]
    fn no_hook_input_is_token_identical() {
        for source in [
            r#"impl Reader {
                #[cfg_attr(feature = "a", uniffi::method(name = "other"))]
                #[uniffi::method(default(value = Example::owned_boundary))]
                pub fn read(&self, value: Example) -> Result<Vec<u8>, CoreError> { loop {} }
                #[uniffi::constructor]
                pub fn new() -> Self { loop {} }
            }"#,
            r#"impl Reader { #[uniffi::method(name = "owned_boundary")] pub fn read(&self) -> Vec<u8> { loop {} } }"#,
            "fn plain() {}",
            "trait T { fn f(&self); }",
        ] {
            let mut item: Item = syn::parse_str(source).unwrap();
            let before = item.to_token_stream().to_string();
            assert!(
                {
                    let consumed = consume(&mut item, quote!(), false).unwrap();
                    consumed.lowers.is_empty() && consumed.args.is_empty()
                },
                "{source}"
            );
            assert_eq!(before, item.to_token_stream().to_string(), "{source}");
        }
    }

    // ---- parser: fail-closed rejection table ------------------------------

    fn assert_all_rejected(cases: &[String]) {
        let accepted: Vec<&String> = cases.iter().filter(|s| prepare(s, false).is_ok()).collect();
        assert!(
            accepted.is_empty(),
            "{} of {} cases were accepted but must be rejected: {accepted:#?}",
            accepted.len(),
            cases.len()
        );
    }

    #[test]
    fn rejects_unsupported_contexts() {
        assert_all_rejected(&[
            // async
            opted("pub async fn read(&self) -> Result<Vec<u8>, E> { loop {} }"),
            // constructors, with and without a receiver-free shape
            in_impl(&format!("#[uniffi::constructor({OPT})]"), "pub fn new() -> Result<Vec<u8>, E> { loop {} }"),
            in_impl(&format!("#[uniffi::constructor({OPT})]"), "pub fn new(&self) -> Result<Vec<u8>, E> { loop {} }"),
            // free functions and other items
            format!("#[uniffi::method({OPT})] fn free() -> Result<Vec<u8>, E> {{ loop {{}} }}"),
            format!("#[uniffi::method({OPT})] struct S;"),
            format!("#[uniffi::method({OPT})] enum E {{ A }}"),
            // associated function without a receiver
            opted("pub fn assoc() -> Result<Vec<u8>, E> { loop {} }"),
            // trait definitions and trait impls
            format!("trait T {{ #[uniffi::method({OPT})] fn f(&self) -> Result<Vec<u8>, E>; }}"),
            format!("impl Tr for Reader {{ #[uniffi::method({OPT})] fn f(&self) -> Result<Vec<u8>, E> {{ loop {{}} }} }}"),
            // an impl-level or non-fn item carrying the option
            format!("#[uniffi::method({OPT})] impl Reader {{ pub fn f(&self) -> Result<Vec<u8>, E> {{ loop {{}} }} }}"),
            format!("impl Reader {{ #[uniffi::method({OPT})] const X: u8 = 1; }}"),
            // remote impls
            format!("#[uniffi::remote(Record)] impl Reader {{ #[uniffi::method({OPT})] fn f(&self) -> Result<Vec<u8>, E> {{ loop {{}} }} }}"),
        ]);
    }

    #[test]
    fn rejects_cfg_attr_at_any_nesting_active_or_inactive() {
        let hook = format!("uniffi::method({OPT})");
        assert_all_rejected(&[
            in_impl(&format!("#[cfg_attr(any(), {hook})]"), SIG),
            in_impl(&format!("#[cfg_attr(all(), {hook})]"), SIG),
            in_impl(&format!("#[cfg_attr(feature = \"x\", {hook})]"), SIG),
            in_impl(&format!("#[cfg_attr(any(), cfg_attr(all(), {hook}))]"), SIG),
            in_impl(
                &format!("#[cfg_attr(any(), cfg_attr(any(), cfg_attr(all(), {hook})))]"),
                SIG,
            ),
            in_impl(&format!("#[cfg_attr(all(), other, {hook})]"), SIG),
            in_impl(
                &format!("#[cfg_attr(all(), uniffi::method(name = \"a\", {OPT}))]"),
                SIG,
            ),
            // An aliased method path is still the option.
            in_impl(&format!("#[cfg_attr(any(), m({OPT}))]"), SIG),
            in_impl(
                &format!("#[cfg_attr(any(), cfg_attr(any(), m({OPT})))]"),
                SIG,
            ),
            // the hook beside a plain method attribute
            in_impl(
                &format!("#[uniffi::method] #[cfg_attr(all(), {hook})]"),
                SIG,
            ),
        ]);
    }

    #[test]
    fn rejects_duplicates_and_second_method_attributes() {
        let second = r#"owned_boundary(module = "crate::m", lower = "other")"#;
        assert_all_rejected(&[
            in_impl(&format!("#[uniffi::method({OPT}, {second})]"), SIG),
            in_impl(
                &format!("#[uniffi::method({OPT})] #[uniffi::method({second})]"),
                SIG,
            ),
            in_impl(&format!("#[uniffi::method({OPT})] #[uniffi::method]"), SIG),
            in_impl(&format!("#[uniffi::method] #[uniffi::method({OPT})]"), SIG),
            in_impl(
                &format!("#[uniffi::method({OPT})] #[uniffi::method(name = \"other\")]"),
                SIG,
            ),
            in_impl(
                &format!("#[uniffi::method(name = \"other\")] #[uniffi::method({OPT})]"),
                SIG,
            ),
            in_impl(
                &format!("#[uniffi::method({OPT})] #[uniffi::constructor]"),
                SIG,
            ),
            in_impl(
                &format!("#[uniffi::constructor] #[uniffi::method({OPT})]"),
                SIG,
            ),
        ]);
    }

    #[test]
    fn rejects_unknown_missing_duplicate_and_malformed_keys() {
        let wrap = |opt: &str| opted_with(opt);
        fn opted_with(opt: &str) -> String {
            in_impl(&format!("#[uniffi::method({opt})]"), SIG)
        }
        assert_all_rejected(&[
            wrap("owned_boundary"),
            wrap("owned_boundary()"),
            wrap(r#"owned_boundary = "crate::m""#),
            wrap(r#"owned_boundary(module = "crate::m")"#),
            wrap(r#"owned_boundary(lower = "plaintext_bytes")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = "f", extra = "x")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = "f", lift = "x")"#),
            wrap(r#"owned_boundary(module = "crate::m", module = "crate::n", lower = "f")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = "f", lower = "g")"#),
            wrap(r#"owned_boundary(module, lower = "f")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower)"#),
            wrap(r#"owned_boundary(module = 7, lower = "f")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = 7)"#),
            wrap(r#"owned_boundary(module = crate::m, lower = "f")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = f)"#),
            wrap(r#"owned_boundary(module(path = "crate::m"), lower = "f")"#),
            // module must be a plain path
            wrap(r#"owned_boundary(module = "", lower = "f")"#),
            wrap(r#"owned_boundary(module = "crate::m::<T>", lower = "f")"#),
            wrap(r#"owned_boundary(module = "crate::m()", lower = "f")"#),
            wrap(r#"owned_boundary(module = "crate::m; other", lower = "f")"#),
            wrap(r#"owned_boundary(module = "<X as Y>::m", lower = "f")"#),
            // lower must be one identifier
            wrap(r#"owned_boundary(module = "crate::m", lower = "")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = "a::b")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = "f()")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = "1f")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = "fn")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = "f; g")"#),
            wrap(r#"owned_boundary(module = "crate::m", lower = "f::<T>")"#),
        ]);
    }

    #[test]
    fn rejects_every_return_type_that_is_not_syntactically_result_vec_u8() {
        let cases: Vec<String> = [
            "-> Vec<u8>",
            "-> Option<Vec<u8>>",
            "-> Result<u8, E>",
            "-> Result<Vec<u16>, E>",
            "-> Result<Vec<u8>>",
            "-> Result<Vec<u8>, E, F>",
            "-> Result<Box<Vec<u8>>, E>",
            "-> Result<&[u8], E>",
            "-> Result<Vec<Vec<u8>>, E>",
            "-> Result<Vec<u8, A>, E>",
            "-> Result<'static, E>",
            "-> Result<Vec<u8>, E>::Output",
            "-> <X as T>::Result<Vec<u8>, E>",
            "-> Self::Result<Vec<u8>, E>",
            "-> my::Vec<u8>",
            "-> Result<my::Vec<u8>, E>",
            "-> my::Result<Vec<u8>, E>",
            "-> impl Into<Vec<u8>>",
            "-> (Vec<u8>, u8)",
            "-> Result<(), E>",
            "",
        ]
        .into_iter()
        .map(|ret| opted(&format!("pub fn read(&self) {ret} {{ loop {{}} }}")))
        .collect();
        assert_all_rejected(&cases);
    }

    #[test]
    fn rejects_udl_remote_and_standalone_use() {
        let source = opted(SIG);
        assert!(prepare(&source, true).is_err());
        assert!(reject_remote_input(source.parse().unwrap()).is_err());
        assert!(reject_remote_input(
            in_impl(&format!("#[cfg_attr(any(), uniffi::method({OPT}))]"), SIG)
                .parse()
                .unwrap()
        )
        .is_err());
        assert!(reject_remote_input(in_impl("#[uniffi::method]", SIG).parse().unwrap()).is_ok());
        assert!(
            reject_unconsumed(quote!(owned_boundary(module = "crate::m", lower = "f"))).is_err()
        );
        assert!(reject_unconsumed(quote!(
            name = "stock",
            owned_boundary(module = "a", lower = "b")
        ))
        .is_err());
        assert!(reject_unconsumed(quote!(name = "stock")).is_ok());
        assert!(reject_unconsumed(quote!()).is_ok());
    }

    // ---- emission ---------------------------------------------------------

    /// Run the consume step and the scaffolding generator the way
    /// `expand_export` does, for one sync method of `impl Reader`.
    fn expand(source: &str) -> String {
        let (item, hooks) = prepare(source, false).expect("source must parse and consume");
        let Item::Impl(imp) = item else {
            panic!("impl expected")
        };
        let syn::ImplItem::Fn(method) = imp.items.into_iter().next().expect("one method") else {
            panic!("fn expected")
        };
        let self_ident: Ident = syn::parse_quote!(Reader);
        let mut sig = FnSignature::new_method(
            self_ident.clone(),
            self_ident,
            method.sig,
            ExportFnArgs::default(),
            String::new(),
        )
        .unwrap();
        for (name, path) in hooks {
            assert_eq!(sig.ident, name);
            sig.owned_lower = Some(path);
        }
        gen_ffi_function(&sig, None, false, None)
            .unwrap()
            .to_string()
    }

    fn stock_lower_expr() -> String {
        let return_ty = quote!(Result<Vec<u8>, CoreError>);
        let lower_return = ffiops::lower_return(&return_ty);
        quote! { #lower_return(uniffi_result) }.to_string()
    }

    fn owned_lower_expr() -> String {
        let return_ty = quote!(Result<Vec<u8>, CoreError>);
        let ffi_return_ty = ffiops::lower_return_type(&return_ty);
        let path: Path = syn::parse_str("crate::ffi::sensitive_buffer::plaintext_bytes").unwrap();
        quote! {
            {
                let uniffi_owned_lower: fn(#return_ty) -> ::std::result::Result<#ffi_return_ty, ::uniffi::RustCallError> = #path;
                uniffi_owned_lower(uniffi_result)
            }
        }
        .to_string()
    }

    #[test]
    fn no_hook_expansion_equals_the_frozen_stock_golden() {
        assert_eq!(expand(&in_impl("#[uniffi::method]", SIG)), STOCK_GOLDEN);
        assert_eq!(expand(&in_impl("", SIG)), STOCK_GOLDEN);
    }

    #[test]
    fn opted_expansion_differs_from_stock_only_in_the_lower_expression() {
        let stock = expand(&in_impl("#[uniffi::method]", SIG));
        let opted = expand(&opted(SIG));
        let stock_lower = stock_lower_expr();
        assert_eq!(
            stock.matches(&stock_lower).count(),
            1,
            "stock lower expression is not unique"
        );
        assert_ne!(stock, opted, "the hook must change the expansion");
        assert_eq!(stock.replace(&stock_lower, &owned_lower_expr()), opted);
    }

    #[test]
    fn opted_expansion_keeps_trace_order_failed_lift_mapping_and_argument_lifts() {
        let opted = expand(&opted(SIG));
        let order: Vec<usize> = [
            "\"calling: {}\"",
            "try_lift",
            "\"lift_args success: {}\"",
            "uniffi_args . 0. read",
            "\"call success: {}\"",
            "uniffi_owned_lower",
            "\"lower_return success: {}\"",
            "\"lift_args error: {}\"",
            "handle_failed_lift",
        ]
        .iter()
        .map(|needle| {
            opted
                .find(needle)
                .unwrap_or_else(|| panic!("missing {needle}"))
        })
        .collect();
        assert!(
            order.windows(2).all(|w| w[0] < w[1]),
            "order changed: {order:?}"
        );
        assert_eq!(opted.matches("handle_failed_lift").count(), 1);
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

    #[test]
    fn opted_expansion_has_no_unsafe_token_beyond_the_stock_expansion() {
        let stock_text = expand(&in_impl("#[uniffi::method]", SIG));
        let opted_text = expand(&opted(SIG));
        assert_ne!(
            stock_text, opted_text,
            "the hook must be applied, or this test proves nothing"
        );
        let stock: TokenStream = stock_text.parse().unwrap();
        let opted: TokenStream = opted_text.parse().unwrap();
        let stock_unsafe = count_ident(stock, "unsafe");
        assert!(
            stock_unsafe >= 1,
            "the control must see the stock `unsafe(no_mangle)`"
        );
        assert_eq!(count_ident(opted.clone(), "unsafe"), stock_unsafe);
        // The injected expression itself is unsafe-free.
        let injected: TokenStream = owned_lower_expr().parse().unwrap();
        assert_eq!(count_ident(injected, "unsafe"), 0);
    }

    #[test]
    fn scaffolding_refuses_an_owned_lower_on_async_constructor_or_function() {
        let self_ident: Ident = syn::parse_quote!(Reader);
        let path: Path = syn::parse_quote!(crate::m::lower);
        let method = |sig: syn::Signature| {
            FnSignature::new_method(
                self_ident.clone(),
                self_ident.clone(),
                sig,
                ExportFnArgs::default(),
                String::new(),
            )
            .unwrap()
        };
        let mut a = method(syn::parse_quote!(async fn read(&self) -> Result<Vec<u8>, E>));
        a.owned_lower = Some(path.clone());
        assert!(
            gen_ffi_function(&a, None, false, None).is_err(),
            "async method"
        );
        let mut c = FnSignature::new_constructor(
            self_ident.clone(),
            self_ident.clone(),
            syn::parse_quote!(fn new() -> Result<Vec<u8>, E>),
            ExportFnArgs::default(),
            String::new(),
        )
        .unwrap();
        c.owned_lower = Some(path.clone());
        assert!(
            gen_ffi_function(&c, None, false, None).is_err(),
            "constructor"
        );
        let mut f = FnSignature::new_function(
            syn::parse_quote!(fn free() -> Result<Vec<u8>, E>),
            ExportFnArgs::default(),
            String::new(),
        )
        .unwrap();
        f.owned_lower = Some(path);
        assert!(
            gen_ffi_function(&f, None, false, None).is_err(),
            "free function"
        );
    }

    #[test]
    fn owned_lower_never_reaches_metadata() {
        let self_ident: Ident = syn::parse_quote!(Reader);
        let sig = |lower: Option<Path>| {
            let method: syn::ImplItemFn = syn::parse_str(SIG).unwrap();
            let mut sig = FnSignature::new_method(
                self_ident.clone(),
                self_ident.clone(),
                method.sig,
                ExportFnArgs::default(),
                String::new(),
            )
            .unwrap();
            sig.owned_lower = lower;
            sig.metadata_expr().unwrap().to_string()
        };
        assert_eq!(sig(None), sig(Some(syn::parse_quote!(crate::m::lower))));
    }
}
