#:project ../src/MkFw.MsiPatch/MkFw.MsiPatch.csproj
if (args.Length < 2)
{
    Console.Error.WriteLine("usage: StampMsiTemplate <msi> <version>");
    return 2;
}

MkFw.MsiPatch.MsiPropertyPatcher.StampTemplateProductCode(args[0], args[1]);
return 0;
